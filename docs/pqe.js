/*
 * pqe rules engine. Runs in the browser and in Node, with no dependencies.
 *
 *   checkConfig(text, stack?) -> { stack, findings[], fixed }
 *   scanCode(text)            -> { findings[] }
 *
 * A finding is { level, title, detail, fix?, line? } where level is
 * "block" (stops post-quantum key exchange), "warn" (check this) or "ok".
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.pqe = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var PQ = "X25519MLKEM768";

  var STACKS = {
    nginx: "nginx",
    apache: "Apache httpd",
    caddy: "Caddy",
    haproxy: "HAProxy",
    node: "Node.js",
    go: "Go (crypto/tls)",
    traefik: "Traefik",
  };

  // ---------- helpers ----------

  function lineOf(text, index) {
    return text.slice(0, index).split("\n").length;
  }

  function hasPQ(list) {
    return /x25519\s*-?\s*mlkem\s*-?\s*768/i.test(list);
  }

  function hasTLS13(list) {
    return /tls\s*v?\s*1\.3|tls13|all/i.test(list);
  }

  function f(level, title, detail, fix, line) {
    var o = { level: level, title: title, detail: detail };
    if (fix) o.fix = fix;
    if (line) o.line = line;
    return o;
  }

  // Parses "OpenSSL 3.0.13", "built with OpenSSL 3.5.1", "BoringSSL", etc.
  function checkOpenSSL(text, findings) {
    var m = text.match(/openssl[\s/]+(\d+)\.(\d+)\.(\d+)/i);
    if (m) {
      var major = +m[1],
        minor = +m[2];
      var ver = m[1] + "." + m[2] + "." + m[3];
      if (major > 3 || (major === 3 && minor >= 5)) {
        findings.push(f("ok", "OpenSSL " + ver + " supports " + PQ, "OpenSSL 3.5 and later include ML-KEM and offer " + PQ + " by default.", null, lineOf(text, m.index)));
      } else {
        findings.push(
          f(
            "block",
            "OpenSSL " + ver + " is too old for post-quantum key exchange",
            "ML-KEM key exchange needs OpenSSL 3.5 or later (or BoringSSL / AWS-LC). Config changes alone won't help until the library is upgraded.",
            "Upgrade to OpenSSL 3.5 or later (check with: openssl version), then rebuild or reinstall the server against it.",
            lineOf(text, m.index)
          )
        );
      }
      return true;
    }
    if (/boringssl|aws-lc/i.test(text)) {
      findings.push(f("ok", "BoringSSL / AWS-LC detected", "Recent BoringSSL and AWS-LC builds support " + PQ + "."));
      return true;
    }
    return false;
  }

  // ---------- stack detection ----------

  function detectStack(text) {
    var t = text;
    if (/\bssl_(protocols|ecdh_curve|certificate)\b|\bserver\s*\{|\blisten\s+\d+\s+ssl/.test(t)) return "nginx";
    if (/\bSSL(Engine|Protocol|OpenSSLConfCmd|CertificateFile)\b|<VirtualHost/i.test(t)) return "apache";
    if (/\bssl-default-bind|\bbind\s+[^\n]*\bssl\b|\bfrontend\s+\S+|\bbackend\s+\S+/.test(t)) return "haproxy";
    if (/\btls\.Config\b|crypto\/tls|CurvePreferences/.test(t)) return "go";
    if (/\bcurvePreferences\b|\btls:\s*\n\s*options:|entryPoints/i.test(t)) return "traefik";
    if (/\b(https|tls)\.createServer\b|\becdhCurve\b|require\(['"](https|tls)['"]\)|from\s+['"](node:)?(https|tls)['"]/.test(t)) return "node";
    if (/^\s*[\w.*:-]+\s*\{[^}]*\b(reverse_proxy|tls|file_server|respond)\b/m.test(t) || /\bcurves\s+x25519/i.test(t)) return "caddy";
    return null;
  }

  // ---------- per-stack rules ----------

  var rules = {};

  rules.nginx = function (text, findings) {
    var fixed = text;
    var curve = /^(\s*)ssl_ecdh_curve\s+([^;]+);/m.exec(text);
    if (curve) {
      var list = curve[2].trim();
      if (list === "auto") {
        findings.push(f("ok", "ssl_ecdh_curve is auto", "nginx leaves the choice to OpenSSL, which offers " + PQ + " first from OpenSSL 3.5."));
      } else if (!hasPQ(list)) {
        var newList = PQ + ":" + list.split(":").filter(Boolean).join(":");
        findings.push(
          f("block", "ssl_ecdh_curve leaves out " + PQ, "This line overrides OpenSSL's defaults, so browsers can't negotiate post-quantum key exchange.", "ssl_ecdh_curve " + newList + ";", lineOf(text, curve.index))
        );
        fixed = fixed.replace(curve[0], curve[1] + "ssl_ecdh_curve " + newList + ";");
      } else {
        findings.push(f("ok", "ssl_ecdh_curve includes " + PQ, list, null, lineOf(text, curve.index)));
      }
    } else {
      findings.push(f("ok", "No ssl_ecdh_curve override", "nginx defaults to auto, so OpenSSL 3.5+ offers " + PQ + " without any change.", "Optional, to be explicit: ssl_ecdh_curve " + PQ + ":X25519:prime256v1;"));
    }
    var proto = /^(\s*)ssl_protocols\s+([^;]+);/m.exec(text);
    if (proto && !hasTLS13(proto[2])) {
      findings.push(f("block", "TLS 1.3 is disabled", "Post-quantum key exchange only exists in TLS 1.3.", "ssl_protocols TLSv1.2 TLSv1.3;", lineOf(text, proto.index)));
      fixed = fixed.replace(proto[0], proto[1] + "ssl_protocols TLSv1.2 TLSv1.3;");
    }
    var conf = /^\s*ssl_conf_command\s+(Groups|Curves)\s+([^;]+);/im.exec(text);
    if (conf && !hasPQ(conf[2])) {
      findings.push(f("block", "ssl_conf_command " + conf[1] + " leaves out " + PQ, "This OpenSSL command overrides the group list.", "ssl_conf_command Groups " + PQ + ":X25519:prime256v1;", lineOf(text, conf.index)));
      fixed = fixed.replace(conf[0], conf[0].replace(conf[2], PQ + ":" + conf[2].trim()));
    }
    return fixed;
  };

  rules.apache = function (text, findings) {
    var fixed = text;
    var cmd = /^(\s*)SSLOpenSSLConfCmd\s+(Curves|Groups)\s+(\S+)/im.exec(text);
    if (cmd) {
      if (!hasPQ(cmd[3])) {
        var nl = PQ + ":" + cmd[3];
        findings.push(f("block", "SSLOpenSSLConfCmd " + cmd[2] + " leaves out " + PQ, "This overrides OpenSSL's default group list.", "SSLOpenSSLConfCmd Groups " + nl, lineOf(text, cmd.index)));
        fixed = fixed.replace(cmd[0], cmd[1] + "SSLOpenSSLConfCmd Groups " + nl);
      } else findings.push(f("ok", "Group list includes " + PQ, cmd[3], null, lineOf(text, cmd.index)));
    } else {
      findings.push(f("ok", "No group override", "Apache uses OpenSSL's defaults, which include " + PQ + " from OpenSSL 3.5.", "Optional, to be explicit: SSLOpenSSLConfCmd Groups " + PQ + ":X25519:secp256r1"));
    }
    var p = /^(\s*)SSLProtocol\s+([^\n]+)/im.exec(text);
    if (p) {
      var v = p[2];
      var on13 = !/-TLSv1\.3/i.test(v) && (/(^|[\s+])TLSv1\.3/i.test(v) || /(^|[\s+])all\b/i.test(v));
      if (!on13) {
        findings.push(f("block", "TLS 1.3 is disabled", "Post-quantum key exchange only exists in TLS 1.3.", "SSLProtocol -all +TLSv1.2 +TLSv1.3", lineOf(text, p.index)));
        fixed = fixed.replace(p[0], p[1] + "SSLProtocol -all +TLSv1.2 +TLSv1.3");
      }
    }
    return fixed;
  };

  rules.haproxy = function (text, findings) {
    var fixed = text;
    var re = /(ssl-default-bind-curves|\bcurves)\s+(\S+)/g,
      m,
      seen = false;
    while ((m = re.exec(text))) {
      seen = true;
      if (!hasPQ(m[2])) {
        var nl = PQ + ":" + m[2];
        findings.push(f("block", m[1] + " leaves out " + PQ, "This list replaces the library's defaults.", m[1] + " " + nl, lineOf(text, m.index)));
        fixed = fixed.replace(m[0], m[1] + " " + nl);
      } else findings.push(f("ok", m[1] + " includes " + PQ, m[2], null, lineOf(text, m.index)));
    }
    if (!seen) findings.push(f("ok", "No curves override", "HAProxy uses the TLS library's defaults, which include " + PQ + " with OpenSSL 3.5+ or AWS-LC.", "Optional, in global: ssl-default-bind-curves " + PQ + ":X25519:P-256"));
    var max = /(ssl-max-ver|ssl-default-bind-options[^\n]*ssl-max-ver)\s+TLSv1\.[0-2]\b/.exec(text);
    if (max) {
      findings.push(f("block", "TLS 1.3 is disabled (ssl-max-ver)", "Post-quantum key exchange only exists in TLS 1.3.", "Remove ssl-max-ver, or set ssl-max-ver TLSv1.3", lineOf(text, max.index)));
      fixed = fixed.replace(/ssl-max-ver\s+TLSv1\.[0-2]\b/g, "ssl-max-ver TLSv1.3");
    }
    if (/no-tlsv13/.test(text)) {
      findings.push(f("block", "no-tlsv13 disables TLS 1.3", "Post-quantum key exchange only exists in TLS 1.3.", "Remove no-tlsv13", lineOf(text, text.indexOf("no-tlsv13"))));
      fixed = fixed.replace(/\s*no-tlsv13/g, "");
    }
    return fixed;
  };

  rules.caddy = function (text, findings) {
    var fixed = text;
    var m = /^(\s*)curves\s+([^\n]+)/im.exec(text);
    if (m) {
      if (!/x25519mlkem768/i.test(m[2])) {
        findings.push(f("block", "curves leaves out x25519mlkem768", "Caddy offers post-quantum key exchange by default (v2.10+), but an explicit curves list turns it off.", "curves x25519mlkem768 " + m[2].trim() + "  (or delete the curves line)", lineOf(text, m.index)));
        fixed = fixed.replace(m[0], m[1] + "curves x25519mlkem768 " + m[2].trim());
      } else findings.push(f("ok", "curves includes x25519mlkem768", m[2].trim(), null, lineOf(text, m.index)));
    } else {
      findings.push(f("ok", "No curves override", "Caddy 2.10 and later negotiate X25519MLKEM768 by default. Run caddy version to confirm you're on 2.10+."));
    }
    var p = /^(\s*)protocols\s+(\S+)(?:\s+(\S+))?/im.exec(text);
    if (p && ((p[3] && !/1\.3/.test(p[3])) || (!p[3] && !/1\.3/.test(p[2])))) {
      findings.push(f("block", "TLS 1.3 is disabled", "Post-quantum key exchange only exists in TLS 1.3.", "protocols tls1.2 tls1.3", lineOf(text, p.index)));
      fixed = fixed.replace(p[0], p[1] + "protocols tls1.2 tls1.3");
    }
    return fixed;
  };

  rules.go = function (text, findings) {
    var fixed = text;
    var m = /CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{([^}]*)\}/.exec(text);
    if (m) {
      if (!/X25519MLKEM768/.test(m[1])) {
        var nl = "tls.X25519MLKEM768, " + m[1].trim();
        findings.push(f("block", "CurvePreferences leaves out X25519MLKEM768", "Go 1.24+ enables post-quantum key exchange only when CurvePreferences is nil or lists it.", "CurvePreferences: []tls.CurveID{" + nl + "}  (or remove the field)", lineOf(text, m.index)));
        fixed = fixed.replace(m[0], "CurvePreferences: []tls.CurveID{" + nl + "}");
      } else findings.push(f("ok", "CurvePreferences includes X25519MLKEM768", m[1].trim(), null, lineOf(text, m.index)));
    } else {
      findings.push(f("ok", "No CurvePreferences override", "Go 1.24 and later offer X25519MLKEM768 by default. Check your go.mod go version is 1.24+."));
    }
    var max = /MaxVersion\s*:\s*tls\.VersionTLS1[0-2]\b/.exec(text);
    if (max) {
      findings.push(f("block", "MaxVersion caps TLS below 1.3", "Post-quantum key exchange only exists in TLS 1.3.", "MaxVersion: tls.VersionTLS13  (or remove it)", lineOf(text, max.index)));
      fixed = fixed.replace(/MaxVersion\s*:\s*tls\.VersionTLS1[0-2]\b/g, "MaxVersion: tls.VersionTLS13");
    }
    var dbg = /tlsmlkem\s*=\s*0/.exec(text);
    if (dbg) findings.push(f("block", "GODEBUG tlsmlkem=0 turns off ML-KEM", "This setting disables post-quantum key exchange for the whole program.", "Remove tlsmlkem=0 from GODEBUG or the //go:debug line", lineOf(text, dbg.index)));
    var gov = /^go\s+1\.(\d+)/m.exec(text);
    if (gov && +gov[1] < 24) findings.push(f("block", "go.mod targets Go 1." + gov[1], "X25519MLKEM768 needs Go 1.24 or later.", "go 1.24  (and build with Go 1.24+)", lineOf(text, gov.index)));
    return fixed;
  };

  rules.node = function (text, findings) {
    var fixed = text;
    var m = /ecdhCurve\s*:\s*(['"`])([^'"`]+)\1/.exec(text);
    if (m) {
      if (!hasPQ(m[2]) && m[2] !== "auto") {
        var nl = PQ + ":" + m[2];
        findings.push(f("block", "ecdhCurve leaves out " + PQ, "This overrides OpenSSL's default group list.", "ecdhCurve: '" + nl + "'", lineOf(text, m.index)));
        fixed = fixed.replace(m[0], "ecdhCurve: " + m[1] + nl + m[1]);
      } else findings.push(f("ok", "ecdhCurve is " + m[2], "Fine as long as Node is linked against OpenSSL 3.5+.", null, lineOf(text, m.index)));
    } else {
      findings.push(f("warn", "No ecdhCurve set", "Node uses OpenSSL's defaults. They include " + PQ + " only when Node is linked against OpenSSL 3.5+.", "Check with: node -p process.versions.openssl  (needs 3.5 or later)"));
    }
    var max = /maxVersion\s*:\s*(['"`])TLSv1(\.[0-2])?\1/.exec(text);
    if (max) {
      findings.push(f("block", "maxVersion caps TLS below 1.3", "Post-quantum key exchange only exists in TLS 1.3.", "maxVersion: 'TLSv1.3'", lineOf(text, max.index)));
      fixed = fixed.replace(max[0], "maxVersion: " + max[1] + "TLSv1.3" + max[1]);
    }
    return fixed;
  };

  rules.traefik = function (text, findings) {
    var fixed = text;
    var m = /curvePreferences\s*[:=]\s*\[?([^\]\n]*(?:\n\s*-\s*[^\n]+)*)/i.exec(text);
    if (m) {
      if (!/X25519MLKEM768/i.test(m[1])) {
        findings.push(f("block", "curvePreferences leaves out X25519MLKEM768", "An explicit list turns off Traefik's post-quantum default (Traefik builds on Go 1.24+).", "Add X25519MLKEM768 as the first entry of curvePreferences, or remove the list", lineOf(text, m.index)));
      } else findings.push(f("ok", "curvePreferences includes X25519MLKEM768", "", null, lineOf(text, m.index)));
    } else {
      findings.push(f("ok", "No curvePreferences override", "Recent Traefik v3 releases offer X25519MLKEM768 by default. Keep Traefik up to date."));
    }
    var max = /maxVersion\s*[:=]\s*["']?VersionTLS1[0-2]\b/i.exec(text);
    if (max) {
      findings.push(f("block", "maxVersion caps TLS below 1.3", "Post-quantum key exchange only exists in TLS 1.3.", "maxVersion: VersionTLS13", lineOf(text, max.index)));
      fixed = fixed.replace(/(maxVersion\s*[:=]\s*["']?)VersionTLS1[0-2]\b/gi, "$1VersionTLS13");
    }
    return fixed;
  };

  function checkConfig(text, stack) {
    text = String(text || "");
    var findings = [];
    var chosen = stack && stack !== "auto" ? stack : detectStack(text);
    checkOpenSSL(text, findings);
    var fixed = text;
    if (chosen && rules[chosen]) {
      fixed = rules[chosen](text, findings);
    } else if (!findings.length) {
      findings.push(f("warn", "Couldn't tell which server this is", "Pick your stack from the list and run the check again."));
    }
    findings.sort(function (a, b) {
      return rank(a.level) - rank(b.level);
    });
    return { stack: chosen, stackName: chosen ? STACKS[chosen] : null, findings: findings, fixed: fixed, changed: fixed !== text };
  }

  function rank(l) {
    return l === "block" ? 0 : l === "warn" ? 1 : 2;
  }

  // ---------- code scan ----------

  var KEX = "Key exchange / encryption: recorded traffic can be decrypted later by a quantum computer (harvest now, decrypt later). Fix first.";
  var SIG = "Signature: only breakable once a quantum computer exists, so plan the move but it's less urgent than key exchange.";

  var CODE_RULES = [
    { kind: "kex", re: /\b(RSA_?OAEP|RSA-OAEP|publicEncrypt|privateDecrypt|PKCS1_OAEP|rsa\.EncryptOAEP|rsa\.EncryptPKCS1v15|Cipher\.getInstance\(\s*"RSA)/, name: "RSA encryption", repl: "Hybrid ML-KEM-768 + X25519 for key transport (KEM), with AES-GCM for the data." },
    { kind: "kex", re: /\b(createECDH|ECDH|ecdh\.|X25519|x25519|diffieHellman|createDiffieHellman|DiffieHellman|KeyAgreement\.getInstance)/, name: "Classical key agreement (ECDH / X25519 / DH)", repl: "X25519MLKEM768 hybrid: X25519 combined with ML-KEM-768." },
    { kind: "sig", re: /\b(rsa\.GenerateKey|generateKeyPair(Sync)?\(\s*['"]rsa|RSA_generate_key|KeyPairGenerator\.getInstance\(\s*"RSA|rsa\.generate_private_key|RSA\.generate|new\s+NodeRSA|RSA-PSS|rsa\.SignPKCS1v15|rsa\.SignPSS)/, name: "RSA keys / signatures", repl: "ML-DSA-65 (FIPS 204), or a hybrid of ML-DSA-65 and your current algorithm during the move." },
    { kind: "sig", re: /\b(ecdsa\.|ECDSA|SHA256withECDSA|generateKeyPair(Sync)?\(\s*['"]ec['"]|ec\.generate_private_key|secp256k1|secp256r1|prime256v1|P-256|elliptic\.P256)/, name: "ECDSA / elliptic-curve signatures", repl: "ML-DSA-65 (FIPS 204), or hybrid ECDSA + ML-DSA-65." },
    { kind: "sig", re: /\b(ed25519|Ed25519|EdDSA)\b/, name: "Ed25519 signatures", repl: "ML-DSA-65 (FIPS 204), or hybrid Ed25519 + ML-DSA-65." },
    { kind: "sig", re: /['"](RS|PS|ES)(256|384|512)['"]|algorithm\s*[:=]\s*['"](RS|PS|ES)\d{3}/, name: "JWT signed with RSA / ECDSA", repl: "Keep tokens short-lived now; move to ML-DSA (JOSE/COSE drafts) when your JWT library supports it." },
  ];

  var LIBS = [
    { re: /["'](node-rsa|jsencrypt|elliptic|node-forge|jsrsasign|tweetnacl|eccrypto)["']/, name: "Classical-only crypto library", repl: "@noble/post-quantum (ML-KEM, ML-DSA) for JavaScript." },
    { re: /^\s*(rsa|ecdsa|pycryptodome|pycryptodomex)\b[\w=<>.~ -]*$/m, name: "Classical-only Python crypto package", repl: "liboqs-python (oqs) or the cryptography package's ML-KEM support where available." },
  ];

  var LANG_HINT = {
    go: "Go: crypto/mlkem is in the standard library since Go 1.24; ML-DSA via github.com/cloudflare/circl (sign/mldsa).",
    js: "JavaScript / Node: @noble/post-quantum (ml_kem768, ml_dsa65).",
    py: "Python: liboqs-python (oqs).",
    java: "Java: JDK 24+ has ML-KEM and ML-DSA built in (JEP 496, 497); or Bouncy Castle.",
  };

  function guessLang(text) {
    if (/^package\s+\w+|import\s+\(\s*\n|\bfunc\s+\w+\(/m.test(text)) return "go";
    if (/\bimport\s+java\.|\bpublic\s+class\b/.test(text)) return "java";
    if (/^\s*(def|import|from)\s+\w+/m.test(text) && !/[;{}]\s*$/m.test(text)) return "py";
    if (/require\(|\bconst\s|\blet\s|=>|"dependencies"\s*:/.test(text)) return "js";
    return null;
  }

  function scanCode(text) {
    text = String(text || "");
    var findings = [];
    var lines = text.split("\n");
    for (var i = 0; i < lines.length; i++) {
      var ln = lines[i];
      if (/ml-?kem|ml_kem|ml-?dsa|ml_dsa/i.test(ln)) continue; // already post-quantum
      for (var r = 0; r < CODE_RULES.length; r++) {
        var rule = CODE_RULES[r];
        var m = rule.re.exec(ln);
        if (m) {
          findings.push({
            level: rule.kind === "kex" ? "block" : "warn",
            kind: rule.kind,
            title: rule.name + " (line " + (i + 1) + ")",
            detail: (rule.kind === "kex" ? KEX : SIG),
            fix: rule.repl,
            line: i + 1,
            match: ln.trim().slice(0, 160),
          });
          break; // one finding per line
        }
      }
    }
    for (var j = 0; j < LIBS.length; j++) {
      var lm = LIBS[j].re.exec(text);
      if (lm) findings.push({ level: "warn", kind: "lib", title: LIBS[j].name + ": " + lm[0].replace(/["']/g, "").trim(), detail: "This library has no post-quantum algorithms.", fix: LIBS[j].repl, line: lineOf(text, lm.index), match: lm[0].trim() });
    }
    var lang = guessLang(text);
    var summary = {
      keyExchange: findings.filter(function (x) { return x.kind === "kex"; }).length,
      signatures: findings.filter(function (x) { return x.kind === "sig"; }).length,
      libraries: findings.filter(function (x) { return x.kind === "lib"; }).length,
    };
    findings.sort(function (a, b) {
      return rank(a.level) - rank(b.level) || a.line - b.line;
    });
    return { findings: findings, summary: summary, language: lang, libraryHint: lang ? LANG_HINT[lang] : null };
  }

  return { checkConfig: checkConfig, scanCode: scanCode, detectStack: detectStack, STACKS: STACKS, PQ_GROUP: PQ, version: "1.0.0" };
});
