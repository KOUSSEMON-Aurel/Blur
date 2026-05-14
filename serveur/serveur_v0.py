#!/usr/bin/env python3
"""
Serveur Blur V0.2 - Écoute et Analyse des paquets Demonware
Écoute TCP sur 3074, 3075, 3100, 28960, 443 et UDP sur 3074.
"""

import socket
import threading
import time
import os

HOST = "0.0.0.0"

def log_dump(data, label, src_ip, proto, port=None):
    """Affiche joliment un paquet réseau."""
    timestamp = time.strftime('%H:%M:%S')
    port_info = f" (Port {port})" if port else ""
    print(f"\n[{timestamp}] {label}{port_info} {proto} depuis {src_ip} ({len(data)} octets)")
    
    hexa = data.hex()
    formatted_hex = ' '.join(hexa[i:i+2] for i in range(0, len(hexa), 2))
    print(f"  HEX: {formatted_hex[:200]}..." if len(formatted_hex) > 200 else f"  HEX: {formatted_hex}")
    
    texte = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
    print(f"  TXT: {texte[:100]}")
    print("-" * 60)

def udp_server():
    """Serveur UDP : gère le STUN Demonware."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, 3074))
    print(f"[*] Serveur UDP (STUN) en écoute sur 3074...")
    
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            log_dump(data, "STUN REQUETE", addr[0], "UDP")
            
            if len(data) < 1:
                continue

            msg_type = data[0]
            
            # Type 0x1E -> 0x1F (demande d'adresse IP externe)
            if msg_type == 0x1e:
                ip_bytes = socket.inet_aton(addr[0])
                port_bytes = addr[1].to_bytes(2, 'little')
                reply = bytes([0x1f, 0x02, 0x00]) + ip_bytes + port_bytes
                sock.sendto(reply, addr)
                log_dump(reply, "STUN REPONSE (1F)", addr[0], "UDP")
            
            # Type 0x14 -> 0x15 (demande double IP)
            elif msg_type == 0x14:
                ip_bytes = socket.inet_aton(addr[0])
                port_bytes = addr[1].to_bytes(2, 'little')
                sec_ip = socket.inet_aton("192.168.34.1")
                sec_port = (3074).to_bytes(2, 'little')
                reply = bytes([0x15, 0x02, 0x00]) + ip_bytes + port_bytes + sec_ip + sec_port
                sock.sendto(reply, addr)
                log_dump(reply, "STUN REPONSE (15)", addr[0], "UDP")
            
            # Type 0x0E -> 0x0F (NAT Traversal probe - Demonware bdNATTrav)
            elif msg_type == 0x0e:
                print("  => 🌐 NAT Traversal probe (0x0E) - connexion P2P en cours !")
                reply = bytes([0x0f, 0x02, 0x00]) + data[3:]
                sock.sendto(reply, addr)
                log_dump(reply, "NAT REPONSE (0F)", addr[0], "UDP")
            
            else:
                print(f"  => ❓ Type STUN inconnu: 0x{msg_type:02X} - on ignore.")
                    
        except Exception as e:
            print(f"[!] Erreur UDP: {e}")

def handle_tcp_client(conn, addr, port_ecoute):
    """Gestion d'un client TCP : Auth (3074/443) et Lobby (3075, 3100, 28960)."""
    client_ip = addr[0]
    print(f"\n[+] NOUVELLE CONNEXION TCP de {client_ip}:{addr[1]} (sur le port {port_ecoute})")

    tcp_buf = b''  # buffer de stream TCP (plusieurs messages peuvent arriver en un chunk)

    try:
        while True:
            chunk = conn.recv(8192)
            if not chunk:
                break
            log_dump(chunk, f"REQUETE", client_ip, "TCP", port_ecoute)
            tcp_buf += chunk

            # === Parseur de stream TCP : traite tous les messages complets dans le buffer ===
            while len(tcp_buf) >= 4:

                # --- Ping : 4 octets nuls ---
                if tcp_buf[:4] == b'\x00\x00\x00\x00':
                    print("  => 🏓 Ping de connexion TCP - on ignore.")
                    tcp_buf = tcp_buf[4:]
                    continue

                # --- TLS Client Hello ---
                if tcp_buf[0] == 0x16:
                    print("  => 🔒 TLS Client Hello détecté (on n'implémente pas TLS).")
                    tcp_buf = b''
                    break

                # --- Message Demonware : 4 bytes = longueur du payload qui suit ---
                msg_len = int.from_bytes(tcp_buf[:4], 'little')

                if msg_len == 0 or msg_len > 65536:
                    print(f"  => ⚠️ Longueur invalide ({msg_len}), flush buffer.")
                    tcp_buf = b''
                    break

                total_len = 4 + msg_len
                if len(tcp_buf) < total_len:
                    break  # message incomplet, attendre plus de données

                # Message complet !
                data    = tcp_buf[4:total_len]   # payload sans les 4 bytes de longueur
                tcp_buf = tcp_buf[total_len:]     # retirer du buffer

                # --- Auth Request sur port 3074 ---
                # Format payload : [type=0x00][txn_id 8B][service_id 2B][opcode 2B][...rest...]
                if port_ecoute == 3074 and len(data) >= 16 and data[0] == 0x00:
                    print("  =>  bdAuthService Request - Envoi de la réponse Auth...")

                    if len(data) >= 13:
                        transaction_id = data[1:9]
                        service_id     = data[9:11]
                        opcode         = data[11:13]
                        print(f"  => Transaction ID : {transaction_id.hex()}")
                        print(f"  => Service ID     : {service_id.hex()}")
                        print(f"  => Opcode         : {opcode.hex()}")
                    else:
                        transaction_id = b'\x00' * 8
                        service_id     = b'\x00\x00'
                        opcode         = b'\x00\x00'

                    # ===== Réponse bdAuthService =====
                    error_code = (700).to_bytes(4, 'little')

                    ip_addr = bytes(map(int, "192.168.34.1".split('.')))

                    user_ticket_account_id = (8).to_bytes(4, 'little') + b'\x01\x00\x00\x00\x00\x00\x00\x00'
                    user_ticket_title_id   = (4).to_bytes(4, 'little') + b'\x00\x00\x00\x00'
                    user_ticket_unk        = (4).to_bytes(4, 'little') + b'\x00\x00\x00\x00'
                    user_ticket_ip         = (4).to_bytes(4, 'little') + ip_addr
                    user_ticket_port       = (2).to_bytes(4, 'little') + (3074).to_bytes(2, 'big')
                    lsg_ticket_ip          = (4).to_bytes(4, 'little') + ip_addr
                    lsg_ticket_port        = (2).to_bytes(4, 'little') + (3075).to_bytes(2, 'big')
                    
                    # Correction Taille Ticket : Blur semble attendre 138 octets (0x8A)
                    TICKET_SIZE = 138
                    user_session           = (TICKET_SIZE).to_bytes(4, 'little') + b'\xBB' * TICKET_SIZE
                    lsg_session            = (TICKET_SIZE).to_bytes(4, 'little') + b'\xAA' * TICKET_SIZE
                    
                    # CD Key extraite de strings.txt (plus longue que la precedente)
                    fake_cd                = b'43FCB2ACF2D72593DD7CD1C69E0F03C07229F4C83166F7B05BA0C5FE3AA3A2D93EK2495783KDKN92939DK\x00'
                    cd_key_encrypted       = len(fake_cd).to_bytes(4, 'little') + fake_cd
                    
                    # Nombre de resultats additionnels (probalement les usernames)
                    result_count           = (0).to_bytes(4, 'little')

                    bd_buffer = (error_code +
                                 user_ticket_account_id +
                                 user_ticket_title_id +
                                 user_ticket_unk +
                                 user_ticket_ip +
                                 user_ticket_port +
                                 lsg_ticket_ip +
                                 lsg_ticket_port +
                                 user_session +
                                 lsg_session +
                                 cd_key_encrypted +
                                 result_count)

                    # Header RPC Reply : [type=0x01][txn_id 8B]
                    # La structure doit etre symetrique a la requete.
                    # Requete : [Type=0][TxnID=8][Service=2][Opcode=2] = 13 bytes
                    # Reponse  : [Type=1][TxnID=8][ErrorCode=4]         = 13 bytes
                    rpc_header = b'\x01' + transaction_id + error_code

                    # On retire DEADBEEF et le padding \x01 car ils corrompent le header RPC dans le stream TCP
                    # Le "Length Prefix" au debut de rpc_msg couvre tout le message
                    # Sauf error_code qu'on a deja mis dans le header rpc
                    payload = rpc_header + bd_buffer[4:] 
                    auth_reply = len(payload).to_bytes(4, 'little') + payload

                    conn.sendall(auth_reply)
                    log_dump(auth_reply[:80], "REPONSE bdAuthService", "Serveur", "TCP", port_ecoute)
                    print("  => ⏳ Auth envoyée. Vérifier breakpoint à 00CEA4B0")

                # --- Paquet sur les ports Lobby ---
                elif port_ecoute in [3075, 3100, 28960]:
                    print(f"  => 📡 LOBBY/LSG Paquet reçu sur port {port_ecoute} (taille payload: {len(data)})")
                    
                    # Handshake LSG : le client envoie souvent un premier paquet de 200 octets (0xC8)
                    if len(data) == 0xC8:
                        print("  => 🤝 Handshake LSG (0xC8) détecté. Envoi de la réponse Server Header Ack...")
                        
                        # Réponse basée sur s1x-client / Demonware
                        # [AB 81] + [D2 00 00 00] + [SessionID 8B] + [Padding/Unk]
                        session_id = b'\x13\x37\x13\x37\x13\x37\x13\x37'
                        lsg_reply_payload = b'\xAB\x81\xD2\x00\x00\x00' + session_id + b'\x00' * 8
                        
                        lsg_reply = len(lsg_reply_payload).to_bytes(4, 'little') + lsg_reply_payload
                        conn.sendall(lsg_reply)
                        log_dump(lsg_reply, "REPONSE LSG Handshake", "Serveur", "TCP", port_ecoute)

                    elif len(data) >= 2 and data[0] == 0xAB and data[1] == 0x82:
                        print("  => 🔐 LSG Auth Request (0x82) détectée ! (Contournement par patch DLL recommandé)")
                        # Pour l'instant, on log juste le debut
                        print(f"  => Ticket reçu : {data[2:20].hex()}...")
                    
                    else:
                        print(f"  => Contenu brut Lobby : {data[:20].hex()}...")

                else:
                    print(f"  => ❓ Paquet inconnu ({len(data)} bytes) sur port {port_ecoute}")

    except Exception as e:
        print(f"[!] Erreur TCP avec {client_ip}: {e}")
    finally:
        conn.close()
        print(f"[-] Connexion fermée par {client_ip}")


def tcp_server(port):
    """Crée un serveur TCP sur le port spécifié."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((HOST, port))
        srv.listen(10)
        print(f"[*] Serveur TCP en écoute sur {port}...")
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_tcp_client, args=(conn, addr, port))
            t.daemon = True
            t.start()
    except OSError as e:
        print(f"[!] Impossible d'écouter sur le port {port}: {e}")

if __name__ == "__main__":
    print("=" * 60)
    print("🚀 BLUR PRIVATE SERVER V0.2 (Extended Diagnostics)")
    print("=" * 60)
    
    # Démarrage UDP
    t_udp = threading.Thread(target=udp_server)
    t_udp.daemon = True
    t_udp.start()
    
    # Démarrage de tous les ports TCP potentiels
    # 3074, 443 : Auth Demonware
    # 3075, 3100, 28960 : Lobby (LSG) potentiels
    ports_tcp = [3074, 3075, 3100, 28960, 443]
    for p in ports_tcp:
        t = threading.Thread(target=tcp_server, args=(p,))
        t.daemon = True
        t.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Arrêt du serveur demandé...")
        os._exit(0)
