# config.py

SCAN_MODE = "list"   # use "range" or "list"

NETWORK_RANGE = "192.168.56.0/24"

TARGET_HOSTS = [
    "192.168.56.10",
    "192.168.56.20",
    "192.168.56.102",
]

COMMON_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    3389,
    3306,
    5432,
    5900,
    8080,
]

TIMEOUT = 0.2
MAX_THREADS = 100