import threading
import requests
import json
import os
import time
import sys
import socket
from queue import Queue
# --- CONFIGURATION ---
LIST_URL = "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_domains.json"
LOCAL_FILE = "disposable_domains.json"

# --- TOP 10 BURNER DOMAINS (Hardcoded for Safety) ---
# Still work wothout internet
HARDCODED_BURNERS = [
    "okexbit.com", "mailinator.com", "temp-mail.org", "guerrillamail.com", 
    "10minutemail.com", "yopmail.com", "dispostable.com", "burnermail.io"
]

def update_disposable_list():
    """Internet se latest list fetch karti hai."""
    if not os.path.exists(LOCAL_FILE) or (time.time() - os.path.getmtime(LOCAL_FILE) > 604800):
        try:
            print("\n[*] Updating threat intelligence database...")
            r = requests.get(LIST_URL, timeout=10)
            if r.status_code == 200:
                with open(LOCAL_FILE, "w") as f:
                    json.dump(r.json(), f)
                print("[+] Database synced successfully.")
            else:
                raise Exception
        except:
            if not os.path.exists(LOCAL_FILE):
                with open(LOCAL_FILE, "w") as f:
                    json.dump([], f)
                print("[!] Warning: Offline mode. Using emergency list.")

def check_phishing_email():
    print("\n" + "="*45)
    print("    CYBERSENTINEL: EMAIL ANALYZER")
    print("="*45)
    email = input("\n[?] Email Address: ").strip()
    
    if "@" not in email:
        print("[-] Error: Wrong Format!")
        return

    update_disposable_list()
    domain = email.split('@')[-1].lower()
    
    # 1. Check in Hardcoded List (Fastest)
    is_bad = False
    if domain in HARDCODED_BURNERS:
        is_bad = True
    
    # 2. Check in Local JSON File
    if not is_bad and os.path.exists(LOCAL_FILE):
        try:
            with open(LOCAL_FILE, "r") as f:
                online_list = json.load(f)
                if domain in online_list:
                    is_bad = True
        except:
            pass

    print(f"[*] Analyzing: {domain}...")
    time.sleep(1)

    if is_bad:
        print(f"\n[!!! ALERT - HIGH RISK !!!]")
        print(f"STATUS  : DISPOSABLE EMAIL")
        print(f"WARNING : {domain} is a known temporary/phishing domain.")
    else:
        print(f"\n[+ ] STATUS: CLEAN / REPUTABLE")
        print(f"REASON  : Standard domain detected.")

# --- NETWORK SCANNER (SAME AS BEFORE) ---
def fetch_online_vulns(service_name, banner):
    """Find realtime Risk Score online from API."""
    # Banner agar chhota hai toh service name combine karke search karte hain
    query = f"{service_name} {banner}".strip()
    api_url = "https://vulners.com/api/v3/search/lucene/"
    params = {"query": query, "size": 3}
    
    try:
        response = requests.get(api_url, params=params, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data['result'] == 'success':
                return data['data']['search']
        return None
    except:
        return None

def scan_port(target_ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.5) # Thoda zyada time banner fetch karne ke liye
        if s.connect_ex((target_ip, port)) == 0:
            try: service_name = socket.getservbyport(port)
            except: service_name = "Unknown"
            
            banner = ""
            try:
                if port == 80 or port == 443 or port == 8080:
                    s.send(b"HEAD / HTTP/1.1\r\nHost: " + target_ip.encode() + b"\r\n\r\n")
                elif port == 21:
                    # FTP welcome banner ka wait karo bina kuch bheje
                    pass
                else:
                    s.send(b"\r\n")
                
                banner = s.recv(1024).decode(errors='ignore').strip()
                # Sirf pehli line lo aur version info extract karo
                banner = banner.split('\n')[0][:100]
            except:
                banner = "Banner Hidden"
            
            open_ports_data.append({"port": port, "service": service_name, "banner": banner})
        s.close()
    except:
        pass

def threader(target_ip, q):
    """Multithreading controller."""
    while not q.empty():
        port = q.get()
        scan_port(target_ip, port)
        q.task_done()

def advanced_recon():
    global open_ports_data
    open_ports_data = [] # Reset old results

    print("\n" + "═"*55)
    print("    CYBERSENTINEL: ADVANCED VULNERABILITY RECON")
    print("═"*55)
    
    target = input("\n[?] Target Domain ya IP: ").strip()
    
    try:
        target_ip = socket.gethostbyname(target)
        print(f"[*] Target IP: {target_ip}")
        print(f"[*] Scanning Ports 1-1024 (Multithreading Active)...")
    except socket.gaierror:
        print("[-] Error: Hostname resolve nahi ho raha. Internet check karein.")
        return

    # Threading Queue
    q = Queue()
    for port in range(1, 1025):
        q.put(port)

    # 100 threads for fast scanning
    for _ in range(100):
        t = threading.Thread(target=threader, args=(target_ip, q))
        t.daemon = True
        t.start()
    
    q.join()

    # Reporting Results
    if open_ports_data:
        print(f"\n[+] Total {len(open_ports_data)} Open Ports Found. Analyzing Threats...")
        for item in sorted(open_ports_data, key=lambda x: x['port']):
            print(f"\n" + "─"*50)
            print(f"PORT: {item['port']} | SERVICE: {item['service']}")
            print(f"BANNER: {item['banner']}")
            
            # Online CVE Lookup
            vulns = fetch_online_vulns(item['service'], item['banner'])
            if vulns:
                print(f"\n    [!!!] VULNERABILITY ALERT:")
                for v in vulns:
                    cve_id = v['_source'].get('id', 'N/A')
                    score = v['_source'].get('cvss', {}).get('score', 'N/A')
                    print(f"    - ID: {cve_id} (Risk: {score})")
                    print(f"      Details: https://vulners.com/cve/{cve_id}")
            else:
                print("    [i] No critical CVEs found in current database.")
    else:
        print("\n[-] Koi open port nahi mila 1-1024 range mein.")

    print("\n[*] Scan Task Complete.")
def main():
    while True:
        print("\n" + "█"*45)
        print("      CYBERSENTINEL v6.5 | BY SHUBHAM")
        print("█"*45)
        print("1. Advanced Network & Vuln Scan")
        print("2. Email Phishing Checker")
        print("3. Exit")
        
        choice = input("\n[>] Choice: ")
        
        if choice == '1':
            advanced_recon()
        elif choice == '2':
            check_phishing()
        elif choice == '3':
            print("Alvida Bhai!")
            sys.exit()
        else:
            print("[-] Invalid Option!")

if __name__ == "__main__":
    main()
