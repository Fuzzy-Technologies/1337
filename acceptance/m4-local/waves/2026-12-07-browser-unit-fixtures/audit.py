from collections import Counter
import importlib.util
import socket
import sys
import pytest

assert importlib.util.find_spec("playwright") is None
attempts = Counter()
process_events = {"subprocess.Popen", "os.posix_spawn", "os.system", "os.fork", "os.exec"}
network_events = {"socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname"}

def Policy(event, arguments):
    internet_socket = event == "socket.__new__" and arguments[1] in (socket.AF_INET, socket.AF_INET6)
    if event in process_events or event in network_events or internet_socket:
        attempts[event] += 1
        raise AssertionError("Unit selection attempted real network or process activity")

sys.addaudithook(Policy)
status = pytest.main(["-p", "xdist.plugin", "-o", "addopts=", "-q",
                      "tests/unit/test_browser_page.py", "tests/unit/test_browser_journey.py",
                      "--junitxml=" + sys.argv[1]])
print("External I/O attempts:", dict(attempts))
assert not attempts
raise SystemExit(status)
