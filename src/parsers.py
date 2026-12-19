import re
from datetime import datetime
from typing import Optional

SSH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<action>Failed|Accepted)\s+password\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<src_ip>\S+)\s+port\s+(?P<port>\d+)"
)

#Nhập vào 1 dòng chữ thô từ file auth.log, bóc tách ttin rồi trả về 1 dict đc chuẩn hoá
def parse_auth_line(line: str, year: Optional[int] = None) -> Optional[dict]:
    """Parse a single Linux auth.log SSH line into the normalized schema."""
    match = SSH_PATTERN.match(line.strip())
    if not match:
        return None
    data = match.groupdict()
    log_year = year or datetime.now().year
    timestamp = datetime.strptime(f"{log_year} {data['timestamp']}", "%Y %b %d %H:%M:%S")
    is_success = data["action"] == "Accepted"
    return {
        "timestamp": timestamp,
        "log_source": "linux_auth",
        "event_type": "ssh_success_login" if is_success else "ssh_failed_login",
        "src_ip": data["src_ip"],
        "user": data["user"],
        "status": "success" if is_success else "failed",
        "details": {
            "host": data["host"],
            "port": data["port"],
            "service": "sshd",
        },
        "raw": line.strip(),
    }
PARSERS = {
    "linux_auth": parse_auth_line,
}

# Đọc toàn bộ file log để gọi hàm parse thích hợp cho từng dòng rồi gom lại thành 1 list các event đc chuẩn hoá
def parse_log_file(file_path: str, log_source: str = "linux_auth") -> list[dict]:
    """Read a log file and return a list of normalized events."""
    parser_func = PARSERS.get(log_source)
    if not parser_func:
        raise ValueError(f"Unsupported log_source: {log_source}")
    events = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            event = parser_func(line)
            if event:
                events.append(event)
    return events
if __name__ == "__main__":
    sample_events = parse_log_file("data/sample_auth.log", "linux_auth")
    print(f"Parsed {len(sample_events)} events:")
    for e in sample_events[:5]:
        print(e)