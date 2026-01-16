import asyncio
import aiofiles
import ipaddress
import os
import ssl
from datetime import datetime
from typing import Set, Tuple

# ========================================
# CONFIGURATION
# ========================================
INPUT_FILE = "iplist.txt"
RANGE_FILE = "range.txt"
OUTPUT_FILE = "ips.txt"
LOG_FILE = "scan.log"
CONFIG_FILE = "scanner_config.txt"

TIMEOUT = 3.0  # Total timeout per IP (paralel TCP/HTTP/HTTPS)
DEFAULT_CONCURRENCY = 1000  # Default max concurrent tasks
PORT_80 = 80
PORT_443 = 443

# ========================================
# CONFIGURATION MANAGER
# ========================================
def load_config() -> int:
    """Load concurrency setting dari file atau input user"""
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                content = f.read().strip()
                if content.isdigit():
                    return int(content)
        except:
            pass
    return None

def save_config(concurrency: int):
    """Save concurrency setting"""
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        f.write(str(concurrency))

def get_concurrency() -> int:
    """Interaktif - tanya user mau berapa concurrency"""
    print("=" * 60)
    print("🔥 FINAL ASYNC RANGE SCANNER - PRO MODE 🔥")
    print("=" * 60)
    
    saved = load_config()
    
    if saved:
        print(f"\n✅ Concurrency tersimpan: {saved}")
        print("\nPilihan:")
        print(f"1. Pakai {saved} (tekan ENTER)")
        print("2. Ganti concurrency baru (ketik angka)")
        print("3. Reset ke default {DEFAULT_CONCURRENCY} (ketik 'default')")
        
        choice = input("\nPilihan: ").strip()
        
        if choice == "":
            print(f"✅ Menggunakan concurrency: {saved}")
            return saved
        elif choice.lower() == "default":
            save_config(DEFAULT_CONCURRENCY)
            print(f"✅ Reset ke default: {DEFAULT_CONCURRENCY}")
            return DEFAULT_CONCURRENCY
        elif choice.isdigit():
            new_val = int(choice)
            if new_val < 1:
                print("⚠️ Minimal 1, menggunakan default...")
                return DEFAULT_CONCURRENCY
            save_config(new_val)
            print(f"✅ Concurrency diset ke: {new_val}")
            return new_val
        else:
            print(f"⚠️ Input tidak valid, menggunakan: {saved}")
            return saved
    else:
        print("\n⚡ SETTING CONCURRENCY (Kecepatan Scan)")
        print("-" * 60)
        print("Concurrency = berapa IP yang di-scan bersamaan")
        print("\nRekomendasi:")
        print("  • 100-500   = Lambat tapi aman (cocok untuk koneksi lemah)")
        print("  • 500-1000  = Sedang (balanced)")
        print("  • 1000-2000 = Cepat (default, perlu koneksi stabil)")
        print("  • 2000-5000 = Sangat cepat (butuh bandwidth besar)")
        print("  • 5000+     = Extreme (bisa overload)")
        print("\n⚠️ Makin tinggi = makin cepat, tapi:")
        print("  - Butuh RAM lebih")
        print("  - Butuh bandwidth lebih")
        print("  - Bisa kena rate limit")
        print("-" * 60)
        
        while True:
            user_input = input(f"\nMasukkan concurrency (default {DEFAULT_CONCURRENCY}): ").strip()
            
            if user_input == "":
                concurrency = DEFAULT_CONCURRENCY
                break
            elif user_input.isdigit():
                concurrency = int(user_input)
                if concurrency < 1:
                    print("❌ Minimal 1!")
                    continue
                break
            else:
                print("❌ Harus angka!")
        
        save_config(concurrency)
        print(f"\n✅ Concurrency diset ke: {concurrency}")
        print(f"💾 Tersimpan di {CONFIG_FILE}\n")
        
        return concurrency

# ========================================
# LOGGING
# ========================================
def log(msg: str):
    """Log ke terminal dan file"""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")

# ========================================
# RANGE GENERATOR
# ========================================
def get_range(ip: str) -> Tuple[str, str]:
    """Dari IP base, ambil range /16"""
    parts = ip.split(".")
    start = f"{parts[0]}.{parts[1]}.0.0"
    end = f"{parts[0]}.{parts[1]}.255.255"
    return start, end

# ========================================
# SCANNER FUNCTIONS
# ========================================
async def check_tcp(ip: str, port: int, timeout: float) -> bool:
    """TCP connect scan"""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return True
    except:
        return False

async def check_http(ip: str, timeout: float) -> bool:
    """HTTP probe (GET /)"""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, PORT_80),
            timeout=timeout
        )
        
        request = f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
        writer.write(request.encode())
        await writer.drain()
        
        response = await asyncio.wait_for(reader.read(1024), timeout=1.0)
        writer.close()
        await writer.wait_closed()
        
        return b"HTTP" in response
    except:
        return False

async def check_https(ip: str, timeout: float) -> bool:
    """HTTPS TLS handshake"""
    try:
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, PORT_443, ssl=ssl_context),
            timeout=timeout
        )
        
        writer.close()
        await writer.wait_closed()
        return True
    except:
        return False

# ========================================
# MAIN SCANNER
# ========================================
async def scan_ip(ip: str, timeout: float) -> bool:
    """
    Scan IP dengan 3 method paralel:
    - TCP connect
    - HTTP probe
    - HTTPS TLS handshake
    
    Return True jika salah satu berhasil (OR logic)
    """
    try:
        # Jalankan 3 check secara bersamaan dengan timeout global
        results = await asyncio.wait_for(
            asyncio.gather(
                check_tcp(ip, PORT_80, timeout),
                check_tcp(ip, PORT_443, timeout),
                check_http(ip, timeout),
                check_https(ip, timeout),
                return_exceptions=True
            ),
            timeout=timeout
        )
        
        # Kalau salah satu True → valid
        return any(r is True for r in results)
    except:
        return False

# ========================================
# ASYNC FILE OPERATIONS
# ========================================
async def load_existing_ranges() -> Set[str]:
    """Load ranges yang sudah pernah di-generate"""
    if not os.path.exists(RANGE_FILE):
        return set()
    
    async with aiofiles.open(RANGE_FILE, mode="r", encoding="utf-8") as f:
        content = await f.read()
        return set(line.strip() for line in content.splitlines() if line.strip())

async def load_existing_ips() -> Set[str]:
    """Load IPs yang sudah pernah ditemukan"""
    if not os.path.exists(OUTPUT_FILE):
        return set()
    
    async with aiofiles.open(OUTPUT_FILE, mode="r", encoding="utf-8") as f:
        content = await f.read()
        return set(line.strip() for line in content.splitlines() if line.strip())

# ========================================
# PROCESS IP RANGE
# ========================================
async def process_ip_range(
    base_ip: str,
    sem: asyncio.Semaphore,
    saved_ranges: Set[str],
    found_ips: Set[str],
    range_lock: asyncio.Lock,
    ip_lock: asyncio.Lock
):
    """Process satu IP base → generate range → scan semua IP di range"""
    
    start, end = get_range(base_ip)
    range_str = f"{start} - {end}"
    
    # Anti-duplikat range
    async with range_lock:
        if range_str in saved_ranges:
            log(f"[SKIP] Range already processed: {range_str}")
            return
        
        saved_ranges.add(range_str)
        
        # Save range immediately
        async with aiofiles.open(RANGE_FILE, mode="a", encoding="utf-8") as rf:
            await rf.write(range_str + "\n")
    
    log(f"[RANGE] Generated: {range_str}")
    
    # Generate semua IP di range
    start_int = int(ipaddress.IPv4Address(start))
    end_int = int(ipaddress.IPv4Address(end))
    
    total_ips = end_int - start_int + 1
    log(f"[INFO] Scanning {total_ips:,} IPs in range {range_str}")
    
    scanned_count = 0
    found_count = 0
    
    for ip_int in range(start_int, end_int + 1):
        ip = str(ipaddress.IPv4Address(ip_int))
        
        # Skip kalau sudah pernah ditemukan
        if ip in found_ips:
            continue
        
        async with sem:
            scanned_count += 1
            
            # Scan dengan timeout global
            is_valid = await scan_ip(ip, TIMEOUT)
            
            if is_valid:
                # Anti-duplikat IP
                async with ip_lock:
                    if ip not in found_ips:
                        found_ips.add(ip)
                        found_count += 1
                        
                        # Save immediately
                        async with aiofiles.open(OUTPUT_FILE, mode="a", encoding="utf-8") as out:
                            await out.write(ip + "\n")
                        
                        log(f"[OPEN] {ip} (found: {found_count})")
        
        # Progress setiap 1000 IP
        if scanned_count % 1000 == 0:
            progress = (scanned_count / total_ips) * 100
            log(f"[PROGRESS] {range_str}: {scanned_count:,}/{total_ips:,} ({progress:.1f}%) - Found: {found_count}")
    
    log(f"[COMPLETE] Range {range_str}: Scanned {scanned_count:,} IPs, Found {found_count} valid IPs")

# ========================================
# MAIN
# ========================================
async def main():
    # Get concurrency dari user
    concurrency = get_concurrency()
    
    log("=" * 60)
    log("FINAL ASYNC RANGE SCANNER - PRO MODE")
    log("=" * 60)
    
    # Load base IPs
    if not os.path.exists(INPUT_FILE):
        log(f"[ERROR] {INPUT_FILE} not found!")
        return
    
    async with aiofiles.open(INPUT_FILE, mode="r", encoding="utf-8") as f:
        content = await f.read()
        base_ips = [line.strip() for line in content.splitlines() if line.strip()]
    
    if not base_ips:
        log("[ERROR] No IPs found in iplist.txt!")
        return
    
    # Load existing data (resume mode)
    saved_ranges = await load_existing_ranges()
    found_ips = await load_existing_ips()
    
    log(f"[INIT] Loaded {len(base_ips)} base IPs")
    log(f"[RESUME] {len(saved_ranges)} ranges already processed")
    log(f"[RESUME] {len(found_ips)} IPs already found")
    log(f"[CONFIG] Timeout: {TIMEOUT}s (parallel TCP/HTTP/HTTPS)")
    log(f"[CONFIG] Concurrency: {concurrency} ⚡")
    log("-" * 60)
    
    # Locks untuk thread-safe operations
    range_lock = asyncio.Lock()
    ip_lock = asyncio.Lock()
    sem = asyncio.Semaphore(concurrency)
    
    # Process semua base IPs
    tasks = [
        process_ip_range(ip, sem, saved_ranges, found_ips, range_lock, ip_lock)
        for ip in base_ips
    ]
    
    await asyncio.gather(*tasks)
    
    log("=" * 60)
    log(f"[DONE] Scan completed!")
    log(f"[RESULT] Total valid IPs found: {len(found_ips)}")
    log(f"[OUTPUT] Results saved to: {OUTPUT_FILE}")
    log("=" * 60)

# ========================================
# RUN
# ========================================
if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log("\n[INTERRUPTED] Scan stopped by user. Progress saved. Run again to resume.")
    except Exception as e:
        log(f"[ERROR] {str(e)}")
