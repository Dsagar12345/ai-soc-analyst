"""People who try to sign in again and again while the domain controller restarts."""
import sys
import threading
import time

from impacket.smbconnection import SMBConnection


def person(login, password):
    until = time.time() + 600
    while time.time() < until:
        try:
            connection = SMBConnection("dc01.corp.internal", "10.10.10.10", timeout=4)
            connection.login(login, password, "corp.internal")
            print(time.strftime("%H:%M:%S"), login, "signed in", flush=True)
            return
        except Exception as error:
            print(time.strftime("%H:%M:%S"), login, str(error)[:60], flush=True)
            time.sleep(1)


threads = [threading.Thread(target=person, args=pair.split(":", 1)) for pair in sys.argv[1:]]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
