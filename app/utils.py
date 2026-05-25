import os
import subprocess

def ping_server(host):
    # Vulnerability: Command Injection
    # The host parameter is directly passed to the shell
    command = f"ping -c 1 {host}"
    try:
        # shell=True is very dangerous here
        result = subprocess.check_output(command, shell=True, text=True)
        return result
    except Exception as e:
        return str(e)

def process_data(data):
    # Vulnerability: Using eval on user input
    try:
        return eval(data)
    except:
        return None
