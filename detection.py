"""
Core packet detection library for Snort
"""

def detect_packet(data):
    """
    Analyzes packet data and determines if it's safe or blocked
    
    Args:
        data (str): Packet data to analyze
        
    Returns:
        str: "safe" or "blocked"
    """
    if not data:
        return "safe"
    
    # Check for malicious patterns
    dangerous_patterns = ["malware", "virus", "exploit", "attack", "ransomware", "trojan"]
    
    data_lower = data.lower()
    for pattern in dangerous_patterns:
        if pattern in data_lower:
            return "blocked"
    
    return "safe"


def get_threat_level(data):
    """
    Returns threat level for packet data
    
    Returns:
        str: "low", "medium", or "high"
    """
    if not data:
        return "low"
    
    data_lower = data.lower()
    
    if "exploit" in data_lower or "attack" in data_lower:
        return "high"
    elif "malware" in data_lower or "virus" in data_lower:
        return "medium"
    else:
        return "low"
