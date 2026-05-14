import socket
import select
import threading

# L'IP reelle des serveurs AMAX (ou le nom de domaine)
AMAX_REMOTE_HOST = "master.amax-emu.com"
AMAX_STUN_HOST = "stun.amax-emu.com"

PORTS_TCP = [80, 443, 3074, 3075, 3100, 28960]
PORT_UDP = 3074

def hexdump(src, length=16, prefix=""):
    FILTER = ''.join([(len(repr(chr(x))) == 3) and chr(x) or '.' for x in range(256)])
    lines = []
    for c in range(0, len(src), length):
        chars = src[c:c+length]
        hex_data = ' '.join(f"{x:02X}" for x in chars)
        printable = ''.join([FILTER[x] for x in chars])
        lines.append(f"{prefix}{c:04x}  {hex_data:<{length*3}}  {printable}")
    return '\n'.join(lines)

def pipe_connection(client_socket, remote_socket, port):
    while True:
        try:
            readable, _, _ = select.select([client_socket, remote_socket], [], [])
            
            for sock in readable:
                data = sock.recv(4096)
                if not data:
                    print(f"[-] Connexion fermée sur le port {port}.")
                    return

                if sock is client_socket:
                    print(f"\n[+] ---> BLUR vers AMAX (Port TCP {port}, {len(data)} octets)")
                    print(hexdump(data, prefix="    "))
                    remote_socket.sendall(data)
                elif sock is remote_socket:
                    print(f"\n[+] <--- AMAX vers BLUR (Port TCP {port}, {len(data)} octets)")
                    print(hexdump(data, prefix="    "))
                    client_socket.sendall(data)

        except Exception as e:
            print(f"[-] Erreur de proxy sur port {port}: {e}")
            return

def handle_tcp_client(client_socket, port):
    print(f"\n[*] Nouvelle connexion TCP locale sur port {port}")
    remote_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        remote_socket.connect((AMAX_REMOTE_HOST, port))
        print(f"[*] Proxy connecté à {AMAX_REMOTE_HOST}:{port}")
        pipe_connection(client_socket, remote_socket, port)
    except Exception as e:
        print(f"[-] Impossible de se connecter au serveur distant {AMAX_REMOTE_HOST}:{port} - {e}")
    finally:
        try:
            client_socket.close()
        except: pass
        try:
            remote_socket.close()
        except: pass

def start_tcp_listener(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    # Permission denied sur 80 pour python classique ? sudo règlera ça
    try:
        server.bind(('0.0.0.0', port))
        server.listen(5)
        print(f"[*] Proxy TCP à l'écoute sur 0.0.0.0:{port}...")
        
        while True:
            client, addr = server.accept()
            threading.Thread(target=handle_tcp_client, args=(client, port), daemon=True).start()
    except Exception as e:
        print(f"[-] Impossible de binder TCP {port} : {e}")

def proxy_udp(port):
    local_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    local_server.bind(('0.0.0.0', port))
    
    remote_ip = socket.gethostbyname(AMAX_STUN_HOST)
    print(f"[*] Proxy UDP (STUN) en relais vers {remote_ip}:{port}...")

    client_mapping = {}

    while True:
        try:
            readable, _, _ = select.select([local_server], [], [])
            for sock in readable:
                data, addr = sock.recvfrom(4096)
                
                if addr[0] != remote_ip:
                    print(f"\n[+] ---> STUN BLUR vers AMAX ({len(data)} octets)")
                    print(hexdump(data, prefix="    "))
                    client_mapping[remote_ip] = addr
                    local_server.sendto(data, (remote_ip, port))
                
                elif addr[0] == remote_ip:
                    print(f"\n[+] <--- STUN AMAX vers BLUR ({len(data)} octets)")
                    print(hexdump(data, prefix="    "))
                    if remote_ip in client_mapping:
                        local_server.sendto(data, client_mapping[remote_ip])

        except Exception as e:
            print(f"[-] Erreur proxy UDP: {e}")

if __name__ == "__main__":
    print("======================================================")
    print("🚀 BLUR PROXY SNIFFER (Man-In-The-Middle)")
    print("======================================================")
    
    # Lancer UDP
    threading.Thread(target=proxy_udp, args=(PORT_UDP,), daemon=True).start()

    # Lancer TCP
    for p in PORTS_TCP:
        threading.Thread(target=start_tcp_listener, args=(p,), daemon=True).start()
    
    try:
        while True:
            pass
    except KeyboardInterrupt:
        print("\n[*] Arrêt du Proxy.")
