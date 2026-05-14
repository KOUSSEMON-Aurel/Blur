import os

# Configuration du patch
BLUR_EXE_PATH = "/home/aurel/CODE/Blur/Blur_Games/Blur.exe"
LOCAL_IP = b"192.168.34.1\0" # L'IP de ton Linux

# Offsets trouves via strings -t x pour Blur v1.2
PATCHES = {
    0xAC493C: b"blur-pc-live.auth.mmp3.demonware.net",
    0xAC4964: b"blur-pc-live.lsg.mmp3.demonware.net",
    0xB22808: b"stun.au.demonware.net",
    0xB22820: b"stun.jp.demonware.net",
    0xB22838: b"stun.eu.demonware.net",
    0xB22850: b"stun.us.demonware.net",
}

def apply_patch():
    if not os.path.exists(BLUR_EXE_PATH):
        print(f"[-] Erreur: {BLUR_EXE_PATH} non trouve.")
        return

    # Backup
    backup_path = BLUR_EXE_PATH + ".bak"
    if not os.path.exists(backup_path):
        import shutil
        shutil.copy2(BLUR_EXE_PATH, backup_path)
        print(f"[*] Backup cree: {backup_path}")

    with open(BLUR_EXE_PATH, "rb+") as f:
        for offset, original_str in PATCHES.items():
            f.seek(offset)
            current_data = f.read(len(original_str))
            
            # On verifie qu'on est au bon endroit
            if current_data == original_str:
                print(f"[+] Patching {original_str.decode()} @ 0x{offset:X}...")
                f.seek(offset)
                # On ecrase avec l'IP locale, completee par des null bytes
                new_data = LOCAL_IP.ljust(len(original_str), b"\0")
                f.write(new_data)
            else:
                print(f"[-] Offset 0x{offset:X} ne contient pas la chaine attendue (Trouve: {current_data})")

    print("[!] Patch binaire termine. Blur.exe pointera desormais vers " + LOCAL_IP.decode()[:-1] + " nativement.")

if __name__ == "__main__":
    apply_patch()
