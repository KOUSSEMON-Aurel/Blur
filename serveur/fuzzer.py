import socket
import time
import struct

HOST = '192.168.34.1'
PORT = 3074

def pack_string(s):
    # bdByteBuffer écrit la taille (uint32 LE) suivi des données + \0
    data = s.encode('utf-8') + b'\x00'
    return struct.pack('<I', len(data)) + data

def pack_buffer(b):
    # Buffer binaire
    return struct.pack('<I', len(b)) + b

def build_payload(error_code_val, cd_key_str, lsg_len, usr_len):
    # 1. Error Code (0 = success)
    err = struct.pack('<I', error_code_val)
    
    # 2. CD Key (String)
    cd = pack_string(cd_key_str)
    
    # 3. LSG ticket (Buffer)
    lsg = pack_buffer(b'\xAA' * lsg_len)
    
    # 4. User Ticket (Buffer)
    usr = pack_buffer(b'\xBB' * usr_len)
    
    payload = err + cd + lsg + usr
    return struct.pack('<I', len(payload)) + payload

def serve():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        print(f"FUZZER TCP en écoute sur {HOST}:{PORT}")
        
        while True:
            try:
                conn, addr = s.accept()
                with conn:
                    print(f"Connexion de {addr}")
                    data = conn.recv(1024)
                    print(f"Reçu (init): {data.hex()}")
                    if data == b'\x00\x00\x00\x00':
                         # Attendre le vrai packet
                         data2 = conn.recv(1024)
                         print(f"Reçu (auth): {data2.hex()}")
                         if data2 and data2[0] == 0x14:
                             # ESSAI NUMERO 1 : Fuzzer
                             # Parfois les tickets font 128 bytes, parfois 256.
                             reply = build_payload(0, "43FCB2ACF2D72593DD7CD1C69E0F03C07229F4C831", 128, 128)
                             print(f"Envoi {len(reply)} bytes")
                             conn.sendall(reply)
            except Exception as e:
                print(e)

if __name__ == "__main__":
    serve()
