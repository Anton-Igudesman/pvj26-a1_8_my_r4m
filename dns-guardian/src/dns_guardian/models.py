""" Data objects for trusted DNS records """

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .resolver import QTYPE, canonical_name

def _normalized_record_type(record_type: str) -> str:
    normalized_type = record_type.upper()
    
    if normalized_type not in QTYPE:
        raise ValueError(f"Unsupported record type: {normalized_type}")
    
    return normalized_type

@dataclass(frozen=True)
class DNSRecord:
    name: str
    record_type: str
    value: str
    
    def __post_init__(self) -> None:
        # Normalize caps before baseline records are compared
        normalized_type = _normalized_record_type(self.record_type)
        
        object.__setattr__(self, "name", canonical_name(self.name))
        object.__setattr__(self, "record_type", normalized_type)
        
    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "type": self.record_type,
            "value": self.value
        }
        
@dataclass(frozen=True)
class DNSObject:
    """ The known-good result expected for one DNS question """
    
    name: str
    record_type: str
    expected_answers: tuple[DNSRecord, ...] = ()
    expected_rcode: str = "NOERROR"
    required_ad: bool = False
    
    def __post_init__(self) -> None:
        # Store DNS question in one form before comparison
        normalized_type = _normalized_record_type(self.record_type)
        
        object.__setattr__(self, "name", canonical_name(self.name))
        object.__setattr__(self, "record_type", normalized_type)
        object.__setattr__(self, "expected_rcode", self.expected_rcode.upper())
        
    def to_observation(self) -> dict[str, Any]:
        # Keep manual baselines compatible with data collected from a resolver
        observation = {
            "name": self.name,
            "type": self.record_type,
            "rcode": self.expected_rcode,
            "answers": [
                answer.to_dict()
                for answer in self.expected_answers
            ]
        }
        
        if self.required_ad:
            observation["require_ad"] = True
            
        return observation