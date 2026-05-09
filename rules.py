import re

# ---------------------------------------------------------------------------
# Detection rules — each entry is (threat_type, compiled_regex)
# ---------------------------------------------------------------------------

SQL_INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"(\b(union|select|insert|update|delete|drop|create|alter|exec|execute)\b.*(from|into|table|where))",
        r"('|\")(\s)*(or|and)(\s)+(\d+|\w+)(\s)*(=|like)(\s)*(\d+|\w+)",
        r"(--\s|--$|\/\*[\s\S]*?\*\/|\bxp_\w+|\bsp_\w+)",
        r"(\b(or|and)\b\s+\w+\s*=\s*\w+)",
        r"(sleep\s*\(|benchmark\s*\(|waitfor\s+delay)",
        r"(char\s*\(|nchar\s*\(|varchar\s*\()",
        r"(\bconvert\s*\(|cast\s*\(.*as\s+\w)",
        r"(information_schema|sysobjects|syscolumns|pg_tables)",
        r"(\bload_file\s*\(|\binto\s+outfile\b)",
    ]
]

XSS_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"<script[\s\S]*?>[\s\S]*?<\/script>",
        r"javascript\s*:",
        r"on\w+\s*=\s*[\"'][^\"']*[\"']",
        r"<\s*(iframe|frame|object|embed|applet|link|meta|style|svg|math)[^>]*>",
        r"expression\s*\(",
        r"vbscript\s*:",
        r"data\s*:\s*text\/html",
        r"&#x?[0-9a-fA-F]+;",
        r"\\x[0-9a-fA-F]{2}",
        r"document\.(cookie|write|location)",
        r"window\.(location|open|eval)",
    ]
]

COMMAND_INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"[;&|`$]\s*(ls|cat|pwd|whoami|id|uname|ps|netstat|ifconfig|wget|curl|bash|sh|python|perl|ruby|php)",
        r"\$\{.*\}",
        r"`[^`]+`",
        r"\beval\s*\(",
        r"(nc\s+-|ncat\s+|netcat\s+)",
    ]
]

PATH_TRAVERSAL_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"\.\.[\/\\]",
        r"%2e%2e[%2f%5c]",
        r"\.\.%[0-9a-fA-F]{2}",
        r"(\/etc\/|\/var\/|\/usr\/|\/root\/|\/home\/|\/proc\/|C:\\Windows|C:\\Users)",
        r"(%252e|%252f|%255c)",
    ]
]

SUSPICIOUS_USER_AGENTS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"(sqlmap|nikto|nessus|nmap|masscan|openvas|burpsuite|w3af|acunetix)",
        r"(havij|pangolin|jbrofuzz|paros|webinspect)",
        r"(zgrab|zmap|shodan|censys)",
        r"(python-requests\/[01]\.|go-http-client|java\/[0-9])",
        r"(<script|javascript:|onload=|onerror=)",
        r"(dirbuster|dirb|gobuster|feroxbuster|ffuf|wfuzz)",
        r"(\bscanner\b|\bcrawler\b|\bspider\b|\bharvester\b)",
    ]
]

# Compile all rule groups into a unified list for easy iteration
ALL_RULES = [
    ("sql_injection",       SQL_INJECTION_PATTERNS),
    ("xss",                 XSS_PATTERNS),
    ("command_injection",   COMMAND_INJECTION_PATTERNS),
    ("path_traversal",      PATH_TRAVERSAL_PATTERNS),
]
