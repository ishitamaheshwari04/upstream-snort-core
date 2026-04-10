"""
Unit tests for packet detection module
"""
import pytest
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from detection import detect_packet, get_threat_level


class TestDetectPacket:
    """Test suite for detect_packet function"""
    
    def test_safe_packet(self):
        """Test that normal traffic is marked safe"""
        assert detect_packet("normal_traffic") == "safe"
    
    def test_empty_packet(self):
        """Test empty packet handling"""
        assert detect_packet("") == "safe"
    
    def test_malware_blocked(self):
        """Test malware is blocked"""
        assert detect_packet("malware_payload") == "blocked"
    
    def test_virus_blocked(self):
        """Test virus is blocked"""
        assert detect_packet("virus_detected") == "blocked"
    
    def test_case_insensitive(self):
        """Test detection is case-insensitive"""
        assert detect_packet("MALWARE") == "blocked"
        assert detect_packet("ViRuS") == "blocked"


class TestThreatLevel:
    """Test suite for get_threat_level function"""
    
    def test_low_threat(self):
        """Test low threat detection"""
        assert get_threat_level("normal") == "low"
    
    def test_medium_threat(self):
        """Test medium threat detection"""
        assert get_threat_level("malware") == "medium"
    
    def test_high_threat(self):
        """Test high threat detection"""
        assert get_threat_level("exploit") == "high"


@pytest.mark.parametrize("input_data,expected", [
    ("normal", "safe"),
    ("test", "safe"),
    ("malware", "blocked"),
    ("virus", "blocked"),
    ("exploit", "blocked"),
    ("attack", "blocked"),
])
def test_various_inputs(input_data, expected):
    """Parameterized test for various inputs"""
    assert detect_packet(input_data) == expected
