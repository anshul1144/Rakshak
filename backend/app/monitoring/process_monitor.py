import psutil

# Cache to persist psutil.Process objects across ticks for accurate cpu_percent calculations
PROCESS_CACHE = {}

# Define a list of common safe/system processes to identify "unknown" executables
SAFE_PROCESS_NAMES = {
    "system idle process", "system", "registry", "smss.exe", "csrss.exe", 
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "spoolsv.exe", 
    "explorer.exe", "taskhostw.exe", "runtimebroker.exe", "searchhost.exe", 
    "shellexperiencehost.exe", "msmpeng.exe", "niseddrv.exe", "chrome.exe", 
    "firefox.exe", "msedge.exe", "msedgewebview2.exe", "python.exe", "node.exe", "git.exe", 
    "code.exe", "cmd.exe", "powershell.exe", "conhost.exe", "wsl.exe",
    "docker.exe", "vmmem", "teams.exe", "slack.exe", "spotify.exe",
    "whatsapp.exe", "whatsapp.root.exe", "antigravity ide.exe", "antigravity-ide.exe"
}

SUSPICIOUS_KEYWORDS = ["miner", "hack", "bypass", "exploit", "mimikatz", "keylogger", "nc.exe"]

def get_running_processes(limit=10):
    global PROCESS_CACHE
    processes = []
    unknown_count = 0
    
    cpu_cores = psutil.cpu_count() or 1
    current_pids = set()
    
    # Iterate over all running process IDs
    for pid in psutil.pids():
        current_pids.add(pid)
        try:
            if pid in PROCESS_CACHE:
                proc = PROCESS_CACHE[pid]
            else:
                proc = psutil.Process(pid)
                PROCESS_CACHE[pid] = proc
                # Initialize first-call baseline for new process objects
                proc.cpu_percent(interval=None)
            
            # Fetch name and raw cpu
            name = proc.name() or "unknown"
            cpu_raw = proc.cpu_percent(interval=None) or 0.0
            
            # Scale CPU to overall total system CPU limit (divide by core count)
            cpu = round(cpu_raw / cpu_cores, 1)
            
            # Hard-cap at 100.0% to prevent transient interval anomalies
            cpu = min(100.0, cpu)
            
            # Memory details
            mem_info = proc.memory_info()
            mem_bytes = mem_info.rss if mem_info else 0
            mem_mb = round(mem_bytes / (1024 * 1024), 1)
            
            # User context
            try:
                username = proc.username() or "SYSTEM"
            except Exception:
                username = "SYSTEM"
            
            # Classify process security level
            status = "Safe"
            is_unknown = False
            
            name_lower = name.lower()
            if name_lower not in SAFE_PROCESS_NAMES and not any(k in name_lower for k in ["windows", "microsoft", "intel", "nvidia"]):
                is_unknown = True
                
            is_suspicious_keyword = any(k in name_lower for k in SUSPICIOUS_KEYWORDS)
            
            if is_suspicious_keyword or (is_unknown and cpu > 70.0):
                status = "Threat"
                unknown_count += 1
            elif cpu > 50.0 or mem_mb > 600.0 or (name_lower in ["powershell.exe", "cmd.exe"] and cpu > 30.0):
                status = "Warning"
            elif is_unknown:
                # Do not count benign unknown background processes as threats
                pass
                
            processes.append({
                "pid": pid,
                "name": name,
                "cpu": cpu,
                "memory": f"{mem_mb} MB",
                "memory_bytes": mem_bytes,
                "user": username,
                "status": status
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
            
    # Clean up dead PIDs from cache to avoid memory leaks
    dead_pids = set(PROCESS_CACHE.keys()) - current_pids
    for pid in dead_pids:
        PROCESS_CACHE.pop(pid, None)
            
    # Sort processes by CPU usage, then memory usage
    processes.sort(key=lambda x: (x['cpu'], x['memory_bytes']), reverse=True)
    
    return {
        "processes_list": processes[:limit],
        "unknown_process_count": unknown_count
    }
