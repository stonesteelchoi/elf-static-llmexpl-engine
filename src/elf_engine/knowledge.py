"""엔진이 쓰는 고정 지식 표 (리눅스 ELF 용).

- BEHAVIORS: 정적 증거로 볼 수 있는 행위와, 그 행위가 해당할 수 있는 MITRE ATT&CK 기법.
- API_RULES: 가져오는 함수 이름 -> (행위, 가중치 1~3). 가중치는 "이 함수가 그 행위를
  얼마나 특정하는가"이지 악성 여부가 아니다.
- STRING_RULES: 문자열 패턴 -> (행위, 가중치).

주의: 이 표는 사람이 손으로 적은 것이다. ATT&CK 기법 번호와 이름은 공식 매트릭스
(https://attack.mitre.org)와 대조해 확인한 뒤에 외부 보고에 쓴다.
"""
from __future__ import annotations

import re

TECHNIQUES: dict[str, str] = {
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1014": "Rootkit",
    "T1016": "System Network Configuration Discovery",
    "T1027.002": "Obfuscated Files or Information: Software Packing",
    "T1033": "System Owner/User Discovery",
    "T1036": "Masquerading",
    "T1037.004": "Boot or Logon Initialization Scripts: RC Scripts",
    "T1040": "Network Sniffing",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1055.008": "Process Injection: Ptrace System Calls",
    "T1057": "Process Discovery",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1070.002": "Indicator Removal: Clear Linux or Mac System Logs",
    "T1070.003": "Indicator Removal: Clear Command History",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1082": "System Information Discovery",
    "T1083": "File and Directory Discovery",
    "T1095": "Non-Application Layer Protocol",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1105": "Ingress Tool Transfer",
    "T1106": "Native API",
    "T1129": "Shared Modules",
    "T1222.002": "File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification",
    "T1486": "Data Encrypted for Impact",
    "T1496": "Resource Hijacking",
    "T1498": "Network Denial of Service",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1547.006": "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
    "T1548.001": "Abuse Elevation Control Mechanism: Setuid and Setgid",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1564.001": "Hide Artifacts: Hidden Files and Directories",
    "T1573": "Encrypted Channel",
    "T1574.006": "Hijack Execution Flow: Dynamic Linker Hijacking",
    "T1620": "Reflective Code Loading",
    "T1622": "Debugger Evasion",
}

# 행위 id -> (한국어 설명, 해당할 수 있는 ATT&CK 기법들, 덧붙일 주의)
BEHAVIORS: dict[str, tuple[str, tuple[str, ...], str]] = {
    "ptrace": ("ptrace 사용(다른 프로세스 조작·디버거 탐지)", ("T1055.008", "T1622"), "디버거와 추적 도구도 쓴다."),
    "memexec": ("파일 없이 메모리에서 실행", ("T1620",), ""),
    "exec": ("다른 프로그램 실행", ("T1106",), "정상 프로그램에도 매우 흔하다."),
    "shell": ("셸 명령 실행", ("T1059.004",), ""),
    "socket": ("소켓 통신", ("T1095",), "정상 프로그램에도 흔하다."),
    "sniff": ("패킷 가로채기", ("T1040",), "네트워크 진단 도구도 쓴다."),
    "http": ("HTTP 통신", ("T1071.001",), ""),
    "download": ("외부에서 파일 내려받기", ("T1105",), ""),
    "dynload": ("실행 중 라이브러리 로딩", ("T1129",), "dlopen/dlsym 은 정상 프로그램에도 흔하다."),
    "crypto": ("암호화 함수 사용", ("T1486", "T1573"),
               "함수만으로는 파일 암호화(랜섬웨어)와 통신 암호화를 구분할 수 없다."),
    "privilege": ("사용자·그룹 ID 변경", ("T1548.001",), "권한을 낮추는 정상 용도가 더 흔하다."),
    "kmod": ("커널 모듈 적재", ("T1547.006", "T1014"), ""),
    "procname": ("프로세스 속성 변경(prctl)", ("T1036",), "prctl 은 용도가 많아 단독으로는 근거가 약하다."),
    "sysinfo": ("시스템 정보 수집", ("T1082",), ""),
    "userinfo": ("사용자 계정 확인", ("T1033",), "정상 프로그램에도 매우 흔하다."),
    "procdisc": ("프로세스 정보 조회(/proc)", ("T1057",), ""),
    "filedisc": ("파일·폴더 탐색", ("T1083",), "정상 프로그램에도 매우 흔하다."),
    "netconf": ("네트워크 설정 조회", ("T1016",), ""),
    "chmod": ("파일 권한 변경", ("T1222.002",), "정상 프로그램에도 흔하다."),
    "selfdelete": ("파일 삭제 명령", ("T1070.004",), ""),
    "cron": ("cron 등록", ("T1053.003",), ""),
    "systemd": ("systemd 서비스 등록", ("T1543.002",), ""),
    "rcscript": ("부팅 스크립트 수정", ("T1037.004",), ""),
    "shellrc": ("셸 시작 파일 수정", ("T1546.004",), ""),
    "ldpreload": ("동적 링커 가로채기(LD_PRELOAD)", ("T1574.006",), ""),
    "sshkeys": ("SSH 인증 키 접근", ("T1098.004",), ""),
    "creds": ("계정 파일 접근", ("T1003.008",), "/etc/passwd 는 정상 프로그램도 읽는다."),
    "firewall": ("방화벽 규칙 변경", ("T1562.004",), ""),
    "deftamper": ("보안 기능 무력화", ("T1562.001",), ""),
    "histclear": ("명령 기록 지우기", ("T1070.003",), ""),
    "logclear": ("시스템 로그 지우기", ("T1070.002",), ""),
    "mining": ("암호화폐 채굴", ("T1496",), ""),
    "ddos": ("서비스 거부 공격 기능", ("T1498",), ""),
    "hiddenpath": ("임시 폴더의 숨김 파일", ("T1564.001",), ""),
    "packing": ("패킹·난독화", ("T1027.002",), ""),
}

# 가져오는 함수 이름 -> (행위, 가중치). 이름은 대소문자를 구분한다.
API_RULES: dict[str, tuple[str, int]] = {
    "ptrace": ("ptrace", 3),
    "memfd_create": ("memexec", 3), "fexecve": ("memexec", 2),
    "execve": ("exec", 1), "execv": ("exec", 1), "execvp": ("exec", 1), "execvpe": ("exec", 1),
    "execl": ("exec", 1), "execlp": ("exec", 1), "execle": ("exec", 1),
    "posix_spawn": ("exec", 1), "posix_spawnp": ("exec", 1),
    "system": ("shell", 2), "popen": ("shell", 2),
    "socket": ("socket", 1), "connect": ("socket", 1), "bind": ("socket", 1), "listen": ("socket", 1),
    "accept": ("socket", 1), "send": ("socket", 1), "recv": ("socket", 1), "sendto": ("socket", 1),
    "recvfrom": ("socket", 1), "getaddrinfo": ("socket", 1), "gethostbyname": ("socket", 1),
    "pcap_open_live": ("sniff", 3), "pcap_loop": ("sniff", 2), "pcap_next": ("sniff", 2),
    "pcap_compile": ("sniff", 1),
    "curl_easy_perform": ("http", 2), "curl_easy_init": ("http", 1), "curl_easy_setopt": ("http", 1),
    "dlopen": ("dynload", 1), "dlsym": ("dynload", 1),
    "EVP_EncryptInit_ex": ("crypto", 2), "EVP_EncryptUpdate": ("crypto", 2), "EVP_CipherInit_ex": ("crypto", 1),
    "EVP_DecryptInit_ex": ("crypto", 1), "AES_encrypt": ("crypto", 2), "AES_set_encrypt_key": ("crypto", 1),
    "RSA_public_encrypt": ("crypto", 2), "SSL_connect": ("crypto", 1),
    "setuid": ("privilege", 1), "setgid": ("privilege", 1), "seteuid": ("privilege", 1),
    "setegid": ("privilege", 1), "setreuid": ("privilege", 1), "setregid": ("privilege", 1),
    "setresuid": ("privilege", 1), "setresgid": ("privilege", 1), "capset": ("privilege", 2),
    "init_module": ("kmod", 3), "finit_module": ("kmod", 3), "delete_module": ("kmod", 3),
    "prctl": ("procname", 1),
    "uname": ("sysinfo", 1), "sysinfo": ("sysinfo", 1), "gethostname": ("sysinfo", 1),
    "getuid": ("userinfo", 1), "geteuid": ("userinfo", 1), "getpwuid": ("userinfo", 1),
    "getpwnam": ("userinfo", 1), "getlogin": ("userinfo", 1), "getlogin_r": ("userinfo", 1),
    "opendir": ("filedisc", 1), "readdir": ("filedisc", 1), "scandir": ("filedisc", 1),
    "nftw": ("filedisc", 1), "ftw": ("filedisc", 1), "glob": ("filedisc", 1), "fts_open": ("filedisc", 1),
    "getifaddrs": ("netconf", 2), "if_nameindex": ("netconf", 2), "if_indextoname": ("netconf", 1),
    "chmod": ("chmod", 1), "fchmod": ("chmod", 1), "fchmodat": ("chmod", 1),
}

API_BEHAVIORS: tuple[str, ...] = tuple(dict.fromkeys(b for b, _ in API_RULES.values()))


def norm_api(name: str) -> str:
    """함수 이름을 표의 키 형태로 바꾼다. 표에 없으면 받은 이름을 그대로 돌려준다.

    readdir64 같은 64비트 변형과 __ptrace 같은 밑줄 붙은 내부 이름을 같은 함수로 본다.
    """
    if name in API_RULES:
        return name
    n = name.lstrip("_")
    if n.startswith(("libc_", "GI_")):
        n = n.split("_", 1)[1]
    if n in API_RULES:
        return n
    if n.endswith("64") and n[:-2] in API_RULES:
        return n[:-2]
    return name


# 문자열 규칙: (행위, 가중치, 정규식). 문자열 묶음(blob) 전체에 한 번씩 적용한다.
STRING_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    ("shell", 3, re.compile(
        r"(?:(?<![\w/.-])(?:/usr|/system)?/bin/|(?<![\w/.-]))(?:ba|da|a|z|k)?sh\s+-c\s[^\n]{0,120}")),
    ("shell", 2, re.compile(r"/bin/busybox\s+[a-z][^\n]{0,80}")),
    ("download", 3, re.compile(
        r"(?i)\b(?:wget|curl|tftp|ftpget)\b[^\n]{0,60}(?:https?://|ftp://|\s-g\s|\s-O\s|%s)[^\n]{0,80}")),
    ("cron", 3, re.compile(r"(?:/etc/cron[\w./-]*|/var/spool/cron[\w./-]*|\bcrontab\s+-[^\n]{0,40})")),
    ("systemd", 3, re.compile(r"(?:/etc/systemd/system[\w./@-]*|/lib/systemd/system/[\w.@-]+|\bsystemctl\s+enable\b[^\n]{0,60})")),
    ("rcscript", 3, re.compile(r"/etc/(?:rc\.local|rc\.d/[\w./-]+|rc\d?\.d/[\w./-]+|init\.d/[\w.-]+|inittab)")),
    ("shellrc", 2, re.compile(r"(?:\.bashrc|\.bash_profile|\.zshrc|/etc/profile(?:\.d/[\w.-]+)?)(?![\w.])")),
    ("ldpreload", 4, re.compile(r"/etc/ld\.so\.preload")),
    ("ldpreload", 2, re.compile(r"\bLD_PRELOAD\b")),
    ("sshkeys", 3, re.compile(r"\.ssh/authorized_keys2?")),
    ("creds", 3, re.compile(r"/etc/shadow(?![\w.-])")),
    ("creds", 1, re.compile(r"/etc/passwd(?![\w.-])")),
    ("firewall", 3, re.compile(
        r"(?i)\biptables\s+(?:-\w+\s+)*-(?:F|X|P|D|I|A)\b[^\n]{0,80}|\bufw\s+disable\b|\bfirewall-cmd\b[^\n]{0,60}"
        r"|\bsystemctl\s+(?:stop|disable)\s+firewalld\b")),
    ("deftamper", 4, re.compile(
        r"(?i)\bsetenforce\s+0\b|SELINUX=disabled|\b(?:systemctl|service)\s+(?:stop\s+)?(?:apparmor|auditd)\b[^\n]{0,20}"
        r"|\bchattr\s+-i\s[^\n]{0,60}")),
    ("histclear", 3, re.compile(
        r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTSIZE=0\b|\bHISTFILE=/dev/null\b|>\s*~?/?[\w/.]*\.bash_history")),
    ("logclear", 3, re.compile(
        r"(?:\brm\s+-\w+\s+|>\s*|\btruncate\b[^\n]{0,20}|\bshred\b[^\n]{0,20})/var/log/[\w./*-]+")),
    ("chmod", 2, re.compile(r"\bchmod\s+(?:\+x|[0-7]{3,4})\s[^\n]{0,80}")),
    ("selfdelete", 2, re.compile(r"\brm\s+-r?f\s[^\n]{0,80}")),
    ("mining", 4, re.compile(r"(?i)stratum\+(?:tcp|ssl)://[^ \t\n\"']{3,120}|\bxmrig\b|\bcryptonight\b|--donate-level")),
    ("ddos", 3, re.compile(r"(?i)\b(?:udp|syn|ack|tcp|http|icmp|dns|gre)[ _-]?flood\w*")),
    # X 서버·세션 관리자가 쓰는 /tmp/.X11-unix 같은 잘 알려진 이름은 뺀다
    ("hiddenpath", 3, re.compile(
        r"/(?:tmp|var/tmp|dev/shm|var/run)/\.(?!(?:X11|ICE|XIM|font|Test)-unix|X\d|X%)[A-Za-z0-9_][\w.-]{1,60}")),
    ("procdisc", 2, re.compile(r"/proc/(?:%[dsu]|\d+|self)/(?:cmdline|exe|status|maps|stat|fd|environ|comm)\b")),
    ("sysinfo", 1, re.compile(r"/proc/(?:cpuinfo|meminfo|version)\b")),
    ("netconf", 1, re.compile(r"/etc/resolv\.conf\b")),
    ("kmod", 3, re.compile(r"\b(?:insmod|modprobe)\s+[^\n]{1,80}")),
)
# 문자열 묶음은 파일 안의 문자열들을 줄바꿈으로 이어 붙인 것이다. 규칙의 \s 가 줄바꿈을 건너
# 이웃한 다른 문자열까지 한 문장으로 읽지 않도록 공백과 탭으로만 읽게 바꾼다.
STRING_RULES = tuple((b, w, re.compile(p.pattern.replace(r"\s", "[ \\t]"), p.flags)) for b, w, p in STRING_RULES)

STRING_BEHAVIORS: tuple[str, ...] = tuple(dict.fromkeys(b for b, _, _ in STRING_RULES))

# IoC 후보 추출용 정규식 (문자열 묶음에 적용)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IOC_PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>\\^`{|}]{4,300}"),
    "ipv4": re.compile(rf"(?<![\w.]){_OCTET}(?:\.{_OCTET}){{3}}(?![\w.])"),
    "email": re.compile(r"\b[\w.+-]{2,64}@[A-Za-z0-9-]{2,63}(?:\.[A-Za-z0-9-]{2,63})+\b"),
    "onion": re.compile(r"\b[a-z2-7]{16,56}\.onion\b"),
    "path": re.compile(
        r"(?<![\w.])/(?:etc|tmp|var|usr|bin|sbin|dev|proc|sys|root|home|opt|lib|lib64|boot|mnt|run)/[\w./+@%-]{2,200}"),
}
COUNT_PATTERNS: dict[str, re.Pattern[str]] = {
    "b64": re.compile(r"[A-Za-z0-9+/]{60,}={0,2}"),
    "useragent": re.compile(r"Mozilla/\d"),
}

# 도움말·버그 신고·라이선스 안내 때문에 정상 프로그램에도 흔히 들어 있는 호스트.
# "안전하다"는 뜻이 아니라 "IoC로서 가치가 낮다"는 뜻이다.
BENIGN_HOST_SUFFIXES: tuple[str, ...] = (
    "gnu.org", "kernel.org", "sourceware.org", "fsf.org", "openssl.org", "debian.org", "ubuntu.com",
    "launchpad.net", "redhat.com", "fedoraproject.org", "archlinux.org", "alpinelinux.org",
    "freedesktop.org", "w3.org", "xmlsoap.org", "purl.org", "ietf.org", "golang.org", "go.dev",
    "python.org", "rust-lang.org", "apache.org", "mozilla.org", "curl.se", "haxx.se", "zlib.net",
    "sqlite.org", "busybox.net", "microsoft.com", "aka.ms",
    # 아래는 배포판 프로그램 1,805개에서 흔했던 프로젝트·배포판 운영 호스트를 한 번 보탠 것이다(README)
    "debian.net", "translationproject.org", "gnupg.org", "gnome.org", "kde.org", "xfce.org",
    "openssh.com", "creativecommons.org", "opensource.org", "adobe.com",
)
# 실제로는 쓰이지 않도록 예약된 최상위 이름
RESERVED_TLDS: frozenset[str] = frozenset({"invalid", "test", "example", "localhost", "local", "internal", "lan"})
# 문서에 쓰라고 예약된 이름(RFC 2606)
RESERVED_HOSTS: tuple[str, ...] = ("example.com", "example.net", "example.org")

STANDARD_SECTIONS: frozenset[str] = frozenset({
    "", ".interp", ".hash", ".dynsym", ".dynstr", ".init", ".plt", ".plt.got", ".plt.sec", ".text", ".fini",
    ".rodata", ".eh_frame_hdr", ".eh_frame", ".init_array", ".fini_array", ".preinit_array", ".data.rel.ro",
    ".dynamic", ".got", ".got.plt", ".data", ".bss", ".comment", ".symtab", ".strtab", ".shstrtab",
    ".tbss", ".tdata", ".jcr", ".ctors", ".dtors", ".gcc_except_table", ".sdata", ".sbss", ".lit4", ".lit8",
    ".rld_map", ".pdr", ".reginfo", ".tm_clone_table", ".data1", ".rodata1", ".relro_padding", ".sframe",
    ".lrodata", ".ldata", ".lbss", ".stapsdt.base", ".opd", ".toc", ".branch_lt", ".iplt", ".rodata.cst16",
    ".gopclntab", ".noptrdata", ".noptrbss", ".typelink", ".itablink", ".gosymtab", ".go.buildinfo",
    ".go.fipsinfo", ".annobin.notes",
})
STANDARD_SECTION_PREFIXES: tuple[str, ...] = (
    ".note.", ".rela.", ".rel.", ".gnu.", ".gnu_", ".debug_", ".zdebug_", ".ARM.", ".MIPS.", ".mdebug.",
    ".text.", ".rodata.", ".data.", ".bss.", ".riscv.",
)
PACKER_SECTIONS: frozenset[str] = frozenset({
    "upx0", "upx1", "upx2", ".upx", ".packed", ".vmp0", ".vmp1", ".vmp2", ".themida", ".shell",
})
UPX_MARKS: tuple[bytes, ...] = (b"UPX!", b"$Info: This file is packed with the UPX")

# 필요한 라이브러리 이름에서 .so 와 버전을 뗀 것
KNOWN_LIBS: tuple[str, ...] = (
    "libc", "libpthread", "libdl", "libm", "librt", "libutil", "libresolv", "libnsl", "libcrypt",
    "libcrypto", "libssl", "libcurl", "libz", "libstdc++", "libgcc_s", "libpcap", "libselinux",
    "libsystemd", "libcap", "libpam", "libdbus-1", "libglib-2.0", "libX11", "libuClibc",
)


def lib_stem(name: str) -> str:
    """libcrypto.so.1.1 -> libcrypto, /lib/libc.so.6 -> libc."""
    base = name.rsplit("/", 1)[-1]
    return base.split(".so", 1)[0]


def is_standard_section(name: str) -> bool:
    return name in STANDARD_SECTIONS or name.startswith(STANDARD_SECTION_PREFIXES)
