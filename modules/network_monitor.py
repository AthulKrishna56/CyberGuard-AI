import socket
import subprocess
import shutil
from typing import Dict, Any, List
import psutil


def get_listening_ports() -> List[Dict[str, Any]]:
    """List local TCP/UDP listening sockets and associated process names."""
    results = []
    for conn in psutil.net_connections(kind="inet"):
        if conn.status == psutil.CONN_LISTEN and conn.laddr:
            proc_name = "Unknown"
            if conn.pid:
                try:
                    proc_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            results.append({
                "ip": conn.laddr.ip,
                "port": conn.laddr.port,
                "protocol": "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
                "pid": conn.pid,
                "process": proc_name,
            })
    return sorted(results, key=lambda x: x["port"])


def get_bandwidth_stats() -> Dict[str, Any]:
    """Return cumulative upload/download bytes across interfaces."""
    io = psutil.net_io_counters()
    return {
        "bytes_sent_mb": round(io.bytes_sent / (1024 * 1024), 2),
        "bytes_recv_mb": round(io.bytes_recv / (1024 * 1024), 2),
        "packets_sent": io.packets_sent,
        "packets_recv": io.packets_recv,
    }


def get_arp_neighbors() -> List[str]:
    """Read local ARP table entries defensively."""
    if shutil.which("ip"):
        res = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=5)
        return [l.strip() for l in res.stdout.splitlines() if l.strip()]
    if shutil.which("arp"):
        res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
        return [l.strip() for l in res.stdout.splitlines() if l.strip()]
    return []