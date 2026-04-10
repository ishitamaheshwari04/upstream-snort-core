# Upstream Snort Core

Core packet detection library for network security testing.

## Features

- Packet threat detection
- Threat level assessment
- Pattern-based blocking

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```python
from detection import detect_packet, get_threat_level

# Detect packet
status = detect_packet("some_data")
print(f"Status: {status}")  # "safe" or "blocked"

# Get threat level
threat = get_threat_level("some_data")
print(f"Threat: {threat}")  # "low", "medium", or "high"
```

## Testing

```bash
pytest tests/ -v
```

## License

MIT
