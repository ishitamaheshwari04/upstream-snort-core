"""
Integration tests for detection module
"""
import pytest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from detection import detect_packet, get_threat_level


class TestDetectionPipeline:
    """Integration tests for complete detection pipeline"""
    
    def test_full_detection_flow(self):
        """Test complete detection workflow"""
        packets = [
            "normal_packet",
            "malware_packet",
            "virus_payload"
        ]
        
        results = [detect_packet(p) for p in packets]
        
        assert results[0] == "safe"
        assert results[1] == "blocked"
        assert results[2] == "blocked"
    
    def test_threat_assessment_pipeline(self):
        """Test threat level assessment"""
        packet = "exploit_attempt"
        
        status = detect_packet(packet)
        threat = get_threat_level(packet)
        
        assert status == "blocked"
        assert threat == "high"
