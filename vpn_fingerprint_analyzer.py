#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vpn_fingerprint_analyzer.py

Công cụ phân tích dấu vân tay VPN thụ động trên PCAP bằng TShark 4.2.2.

The unit of analysis is one PCAP = one capture/session.  The tool does not
turn packets into independent training samples, does not inspect decrypted
content, and does not claim to identify a user, violation, or website.  Its
rules are conservative, evidence-based, and UNCALIBRATED design rules; any
score is an auditable prioritisation signal, not an enterprise performance
claim.

Chỉ dùng Python 3 standard library; TShark 4.2.2 phải có trong PATH.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

VERSION = "1.0.0"
EXPECTED_TSHARK_VERSION = "4.2.2"

# These are initial, UNCALIBRATED rules.  They are intentionally kept in one
# place so a later study can tune them without changing the parser.
DEFAULT_OPENVPN_PORT = 1194
DEFAULT_WIREGUARD_PORT = 51820
DEFAULT_IAT_TOLERANCE_SECONDS = 2.0
DEFAULT_IAT_MIN_INTERVALS = 2
DEFAULT_PROTOCOL_THRESHOLD = 40
DEFAULT_VPN_THRESHOLD = 30

# OpenVPN's packet header encodes opcode in the high five bits.  The set is
# used only after the actual openvpn dissector and both type/opcode fields have
# been observed; UDP/1194 alone never activates this rule.
OPENVPN_OPCODE_RANGE = set(range(1, 10))
# WireGuard message type is the first four bytes, little-endian.  The standard
# UDP payload sizes are message-size evidence, not frame lengths.
WG_MESSAGE_TYPES = {1, 2, 3, 4}
WG_EXACT_LENGTHS = {32, 64, 92, 148}

FIELD_NAMES = [
    "frame.number", "frame.time_relative", "frame.time_epoch", "frame.len",
    "frame.protocols", "ip.src", "ip.dst", "ip.proto",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "udp.length", "data.data", "udp.payload",
    "openvpn.plen", "openvpn.type", "openvpn.opcode", "openvpn.keyid",
    "openvpn.mpid", "wg.response_to", "wg.response_in",
    "isakmp.version", "isakmp.ispi", "isakmp.rspi", "isakmp.typepayload",
    "isakmp.nextpayload", "isakmp.flags", "esp.spi", "esp.sequence",
]

# CSV summary has stable, flat fields so it is usable without pandas.
CSV_FIELDS = [
    "pcap", "label", "protocol_candidates", "decision", "score",
    "score_group_openvpn", "score_group_wireguard", "score_group_ipsec",
    "score_group_supporting", "matched_rules", "evidence_count", "warnings",
    "errors", "packet_count", "capture_duration_s", "total_frame_bytes",
    "udp_packet_count", "tcp_packet_count", "esp_packet_count",
    "openvpn_dissector_packets", "wg_dissector_packets", "isakmp_packets",
    "ports", "phase_names",
]


class AnalyzerError(Exception):
    """Expected, user-facing analysis error."""


@dataclass
class Config:
    """Rule/configuration values.  Scores are deliberately labelled uncalibrated."""

    openvpn_port: int = DEFAULT_OPENVPN_PORT
    wireguard_port: int = DEFAULT_WIREGUARD_PORT
    iat_tolerance: float = DEFAULT_IAT_TOLERANCE_SECONDS
    iat_min_intervals: int = DEFAULT_IAT_MIN_INTERVALS
    protocol_threshold: int = DEFAULT_PROTOCOL_THRESHOLD
    vpn_threshold: int = DEFAULT_VPN_THRESHOLD

    def as_dict(self) -> Dict[str, Any]:
        return {
            "openvpn_port": self.openvpn_port,
            "wireguard_port": self.wireguard_port,
            "iat_tolerance_seconds": self.iat_tolerance,
            "iat_min_intervals": self.iat_min_intervals,
            "protocol_threshold": self.protocol_threshold,
            "vpn_threshold": self.vpn_threshold,
            "calibration_status": "UNCALIBRATED_INITIAL_DESIGN_RULES",
        }


@dataclass
class Packet:
    """Normalised one-row TShark observation; missing fields remain None/empty."""

    raw: Dict[str, str]
    frame: Optional[int] = None
    time: Optional[float] = None
    frame_len: Optional[int] = None
    protocols: str = ""
    ip_src: str = ""
    ip_dst: str = ""
    ip_proto: Optional[int] = None
    tcp_srcport: Optional[int] = None
    tcp_dstport: Optional[int] = None
    udp_srcport: Optional[int] = None
    udp_dstport: Optional[int] = None
    udp_length: Optional[int] = None
    data_hex: str = ""
    udp_payload: str = ""
    openvpn_plen: Optional[int] = None
    openvpn_type: Optional[int] = None
    openvpn_opcode: Optional[int] = None
    openvpn_keyid: Optional[int] = None
    openvpn_mpid: Optional[int] = None
    wg_response_to: str = ""
    wg_response_in: str = ""
    isakmp_version: str = ""
    isakmp_ispi: str = ""
    isakmp_rspi: str = ""
    isakmp_typepayload: str = ""
    isakmp_nextpayload: str = ""
    isakmp_flags: str = ""
    esp_spi: str = ""
    esp_sequence: Optional[int] = None

    @property
    def udp(self) -> bool:
        return self.ip_proto == 17 or ":udp" in self.protocols

    @property
    def tcp(self) -> bool:
        return self.ip_proto == 6 or ":tcp" in self.protocols

    @property
    def ports(self) -> Set[int]:
        return {p for p in (self.udp_srcport, self.udp_dstport,
                            self.tcp_srcport, self.tcp_dstport) if p is not None}

    @property
    def has_openvpn_dissector(self) -> bool:
        return "openvpn" in self.protocols.split(":")

    @property
    def has_wg_dissector(self) -> bool:
        return "wg" in self.protocols.split(":")

    @property
    def has_isakmp_dissector(self) -> bool:
        return "isakmp" in self.protocols.split(":")

    @property
    def has_udpencap(self) -> bool:
        return "udpencap" in self.protocols.split(":")

    @property
    def has_esp_dissector(self) -> bool:
        return "esp" in self.protocols.split(":")

    def udp_payload_hex(self) -> str:
        value = self.udp_payload or self.data_hex
        return re.sub(r"[^0-9A-Fa-f]", "", value)

    def wg_raw_type_and_length(self) -> Tuple[Optional[int], Optional[int]]:
        """Return standard WireGuard type and UDP payload length, if parseable."""
        payload = self.udp_payload_hex()
        if not self.udp or len(payload) < 8 or len(payload) % 2:
            return None, None
        try:
            msg_type = int.from_bytes(bytes.fromhex(payload[:8]), "little")
        except ValueError:
            return None, None
        if self.udp_length is not None and self.udp_length >= 8:
            payload_length = self.udp_length - 8
        else:
            payload_length = len(payload) // 2
        return msg_type, payload_length


def _clean(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().strip('"')


def _int(value: Any) -> Optional[int]:
    text = _clean(value)
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return None


def _float(value: Any) -> Optional[float]:
    text = _clean(value)
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _first(value: str) -> str:
    return _clean(value).split(",", 1)[0].strip()


def packet_from_row(row: Dict[str, str]) -> Packet:
    """Parse a TShark row and tolerate absent/malformed optional fields."""
    return Packet(
        raw={k: _clean(v) for k, v in row.items()},
        frame=_int(row.get("frame.number")),
        time=_float(row.get("frame.time_relative"))
        if _float(row.get("frame.time_relative")) is not None
        else _float(row.get("frame.time_epoch")),
        frame_len=_int(row.get("frame.len")),
        protocols=_clean(row.get("frame.protocols")),
        ip_src=_clean(row.get("ip.src")), ip_dst=_clean(row.get("ip.dst")),
        ip_proto=_int(row.get("ip.proto")),
        tcp_srcport=_int(row.get("tcp.srcport")),
        tcp_dstport=_int(row.get("tcp.dstport")),
        udp_srcport=_int(row.get("udp.srcport")),
        udp_dstport=_int(row.get("udp.dstport")),
        udp_length=_int(row.get("udp.length")),
        data_hex=_clean(row.get("data.data")),
        udp_payload=_clean(row.get("udp.payload")),
        openvpn_plen=_int(row.get("openvpn.plen")),
        openvpn_type=_int(row.get("openvpn.type")),
        openvpn_opcode=_int(row.get("openvpn.opcode")),
        openvpn_keyid=_int(row.get("openvpn.keyid")),
        openvpn_mpid=_int(row.get("openvpn.mpid")),
        wg_response_to=_clean(row.get("wg.response_to")),
        wg_response_in=_clean(row.get("wg.response_in")),
        isakmp_version=_clean(row.get("isakmp.version")),
        isakmp_ispi=_clean(row.get("isakmp.ispi")),
        isakmp_rspi=_clean(row.get("isakmp.rspi")),
        isakmp_typepayload=_clean(row.get("isakmp.typepayload")),
        isakmp_nextpayload=_clean(row.get("isakmp.nextpayload")),
        isakmp_flags=_clean(row.get("isakmp.flags")),
        esp_spi=_clean(row.get("esp.spi")),
        esp_sequence=_int(row.get("esp.sequence")),
    )


def _run(command: Sequence[str], *, text: bool = True) -> subprocess.CompletedProcess:
    """Run without a shell; no user path is interpolated into a shell command."""
    try:
        return subprocess.run(command, capture_output=True, text=text, check=False)
    except FileNotFoundError as exc:
        raise AnalyzerError(f"Dependency not found: {command[0]}") from exc
    except OSError as exc:
        raise AnalyzerError(f"Cannot execute {command[0]}: {exc}") from exc


def tshark_version() -> Tuple[str, Optional[str]]:
    """Return version text and a warning when the available TShark is unexpected."""
    proc = _run(["tshark", "--version"])
    text = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode != 0:
        raise AnalyzerError(f"tshark --version failed: {text}")
    match = re.search(r"TShark(?:\s+\([^)]*\))?\s+(\d+\.\d+\.\d+)\b", text)
    version = match.group(1) if match else "unknown"
    warning = None if version == EXPECTED_TSHARK_VERSION else (
        f"Available TShark is {version}; this tool was designed/tested for "
        f"TShark {EXPECTED_TSHARK_VERSION}."
    )
    return version, warning


def run_tshark_fields(pcap: Path) -> Tuple[List[Packet], Dict[str, Any]]:
    """Extract all requested fields in one auditable TShark pass."""
    command = ["tshark", "-n", "-r", str(pcap), "-T", "fields",
               "-E", "header=y", "-E", "separator=\t", "-E", "quote=d",
               "-E", "occurrence=a", "-E", "aggregator=,", ]
    for field_name in FIELD_NAMES:
        command.extend(["-e", field_name])
    proc = _run(command)
    stderr = (proc.stderr or "").strip()
    if proc.returncode != 0:
        raise AnalyzerError(f"TShark failed for {pcap}: {stderr or 'unknown error'}")
    lines = (proc.stdout or "").splitlines()
    if not lines:
        return [], {"tshark_stderr": stderr, "rows": 0, "command": command}
    try:
        parsed = list(csv.DictReader(lines, delimiter="\t", quotechar='"'))
    except csv.Error as exc:
        raise AnalyzerError(f"Cannot parse TShark fields for {pcap}: {exc}") from exc
    packets = [packet_from_row(row) for row in parsed]
    return packets, {"tshark_stderr": stderr, "rows": len(packets), "command": command}


def _frame_ref(packet: Packet) -> Dict[str, Any]:
    return {"frame": packet.frame, "time_s": round(packet.time, 9)
            if packet.time is not None else None,
            "src": packet.ip_src or None, "dst": packet.ip_dst or None,
            "frame_len": packet.frame_len, "protocols": packet.protocols or None}


def _evidence(rule_id: str, category: str, strength: str, description: str,
              packets: Iterable[Packet], values: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "rule_id": rule_id, "category": category, "strength": strength,
        "description": description,
        "observations": [_frame_ref(p) for p in packets],
        "values": values or {},
    }


def _iat_stats(packets: Sequence[Packet], config: Config) -> Optional[Dict[str, Any]]:
    times = sorted(p.time for p in packets if p.time is not None)
    if len(times) < config.iat_min_intervals + 1:
        return None
    intervals = [b - a for a, b in zip(times, times[1:]) if b > a]
    if len(intervals) < config.iat_min_intervals:
        return None
    mean = sum(intervals) / len(intervals)
    variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
    histogram = Counter(round(x, 1) for x in intervals)
    return {
        "count": len(intervals), "min_s": round(min(intervals), 6),
        "mean_s": round(mean, 6), "max_s": round(max(intervals), 6),
        "cv": round(math.sqrt(variance) / mean, 6) if mean else None,
        "rounded_peaks": [[k, v] for k, v in histogram.most_common(6)],
    }


def _phase_observations(packets: Sequence[Packet], direct: Dict[str, List[Packet]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Retain coarse phases/observations without asserting application content."""
    phases: Set[str] = set()
    observations: List[Dict[str, Any]] = []
    ovpn = direct.get("openvpn", [])
    wg = direct.get("wireguard", [])
    ike = direct.get("ipsec", [])
    if ovpn:
        phases.add("OPENVPN_CONTROL_OR_MAINTENANCE")
        types = sorted({p.openvpn_type for p in ovpn if p.openvpn_type is not None})
        opcodes = sorted({p.openvpn_opcode for p in ovpn if p.openvpn_opcode is not None})
        observations.append({"phase": "OPENVPN_CONTROL_OR_MAINTENANCE",
                             "frames": [p.frame for p in ovpn if p.frame is not None],
                             "observed_types": types, "observed_opcodes": opcodes,
                             "observed_mpid": sorted({p.openvpn_mpid for p in ovpn if p.openvpn_mpid is not None})})
    if wg:
        phases.add("WIREGUARD_HANDSHAKE_OR_DATA")
        types = sorted({p.wg_raw_type_and_length()[0] for p in wg if p.wg_raw_type_and_length()[0] is not None})
        observations.append({"phase": "WIREGUARD_HANDSHAKE_OR_DATA",
                             "frames": [p.frame for p in wg if p.frame is not None],
                             "raw_message_types": types,
                             "responses_observed": sum(bool(p.wg_response_to or p.wg_response_in) for p in wg)})
    if ike:
        phases.add("IPSEC_IKE_OR_UDP_ENCAP")
        observations.append({"phase": "IPSEC_IKE_OR_UDP_ENCAP",
                             "frames": [p.frame for p in ike if p.frame is not None],
                             "isakmp_versions": sorted({p.isakmp_version for p in ike if p.isakmp_version}),
                             "esp_spis": sorted({p.esp_spi for p in packets if p.esp_spi}),
                             "esp_sequence_count": sum(p.esp_sequence is not None for p in packets)})
    if not phases and packets:
        phases.add("NON_VPN_OR_UNCLASSIFIED_TRAFFIC")
    return sorted(phases), observations


def analyze_packets(pcap: Path, packets: Sequence[Packet], config: Config,
                    label: Optional[str] = None, tshark_meta: Optional[Dict[str, Any]] = None,
                    client_ip: Optional[str] = None) -> Dict[str, Any]:
    """Apply session-level rules to all rows from one PCAP."""
    warnings: List[str] = []
    errors: List[str] = []
    if not packets:
        warnings.append("No TShark packet rows were returned; fields may be missing or capture may be empty.")
    missing_field_count = sum(1 for name in FIELD_NAMES if not any(name in p.raw for p in packets)) if packets else len(FIELD_NAMES)
    if missing_field_count:
        warnings.append(f"{missing_field_count} requested field columns were absent from TShark output; optional fields are handled as missing.")

    selected = list(packets)
    if client_ip:
        client_packets = [p for p in packets if client_ip in {p.ip_src, p.ip_dst}]
        if client_packets:
            selected = client_packets
        else:
            warnings.append(f"--client-ip {client_ip} was not present in IP rows; using all capture rows.")

    openvpn_packets = [p for p in selected if p.has_openvpn_dissector]
    openvpn_typed = [p for p in openvpn_packets
                     if p.openvpn_type is not None and p.openvpn_opcode is not None
                     and p.openvpn_opcode in OPENVPN_OPCODE_RANGE]
    wg_dissector_packets = [p for p in selected if p.has_wg_dissector and p.udp]
    wg_raw_packets = []
    wg_raw_types: Counter = Counter()
    wg_raw_lengths: Counter = Counter()
    for p in selected:
        msg_type, msg_len = p.wg_raw_type_and_length()
        if p.udp and msg_type in WG_MESSAGE_TYPES and msg_len is not None:
            # Type-specific standard lengths prevent arbitrary UDP/frame sizes
            # from becoming WireGuard evidence.
            valid = ((msg_type == 1 and msg_len == 148) or
                     (msg_type == 2 and msg_len == 92) or
                     (msg_type == 3 and msg_len == 64) or
                     (msg_type == 4 and msg_len >= 32))
            if valid:
                wg_raw_packets.append(p)
                wg_raw_types[msg_type] += 1
                wg_raw_lengths[msg_len] += 1
    isakmp_packets = [p for p in selected if p.has_isakmp_dissector and p.udp]
    udpencap_vpn_packets = [p for p in selected if p.has_udpencap and p.udp]
    esp_packets = [p for p in selected if p.ip_proto == 50 or p.has_esp_dissector]

    evidence: List[Dict[str, Any]] = []
    group_scores: Dict[str, int] = {"openvpn": 0, "wireguard": 0, "ipsec": 0, "supporting": 0}
    matched_rules: List[str] = []
    direct: Dict[str, List[Packet]] = {"openvpn": [], "wireguard": [], "ipsec": []}

    # OVPN-01 is the only decisive OpenVPN rule: dissector + observed type/opcode.
    if openvpn_typed:
        matched_rules.append("OVPN-01")
        group_scores["openvpn"] += 60
        direct["openvpn"] = openvpn_typed
        evidence.append(_evidence(
            "OVPN-01", "openvpn", "direct",
            "Actual openvpn dissector and observed openvpn.type + valid openvpn.opcode.",
            openvpn_typed,
            {"types": sorted({p.openvpn_type for p in openvpn_typed}),
             "opcodes": sorted({p.openvpn_opcode for p in openvpn_typed}),
             "plen_values": sorted({p.openvpn_plen for p in openvpn_typed if p.openvpn_plen is not None}),
             "keyids": sorted({p.openvpn_keyid for p in openvpn_typed if p.openvpn_keyid is not None}),
             "mpids": sorted({p.openvpn_mpid for p in openvpn_typed if p.openvpn_mpid is not None})}))
    elif openvpn_packets:
        warnings.append("openvpn protocol rows exist, but type/opcode were not both observed; no OpenVPN direct rule fired.")
    ovpn_port_packets = [p for p in selected if p.udp and config.openvpn_port in p.ports]
    if ovpn_port_packets:
        matched_rules.append("OVPN-SUPPORT-PORT")
        group_scores["supporting"] += 5
        evidence.append(_evidence(
            "OVPN-SUPPORT-PORT", "supporting", "supporting_only",
            f"UDP port {config.openvpn_port}; port is supporting evidence only.",
            ovpn_port_packets, {"port": config.openvpn_port}))

    # WG-01 accepts actual wg dissector evidence; WG-02 is a conservative raw fallback.
    if wg_dissector_packets:
        matched_rules.append("WG-01")
        group_scores["wireguard"] += 60
        direct["wireguard"] = wg_dissector_packets
        evidence.append(_evidence(
            "WG-01", "wireguard", "direct",
            "Actual wg dissector observed on UDP rows.", wg_dissector_packets,
            {"response_to_values": sorted({p.wg_response_to for p in wg_dissector_packets if p.wg_response_to}),
             "response_in_values": sorted({p.wg_response_in for p in wg_dissector_packets if p.wg_response_in})}))
    elif wg_raw_packets:
        matched_rules.append("WG-02")
        group_scores["wireguard"] += 50
        direct["wireguard"] = wg_raw_packets
        evidence.append(_evidence(
            "WG-02", "wireguard", "direct_fallback",
            "UDP rows have a valid raw WireGuard first-4-byte message type and type-specific UDP payload length; frame length alone is not used.",
            wg_raw_packets, {"message_types": dict(sorted(wg_raw_types.items())),
                              "udp_payload_lengths": dict(sorted(wg_raw_lengths.items()))}))
    wg_port_packets = [p for p in selected if p.udp and config.wireguard_port in p.ports]
    if wg_port_packets:
        matched_rules.append("WG-SUPPORT-PORT")
        group_scores["supporting"] += 5
        evidence.append(_evidence(
            "WG-SUPPORT-PORT", "supporting", "supporting_only",
            f"UDP port {config.wireguard_port}; port is supporting evidence only.",
            wg_port_packets, {"port": config.wireguard_port}))

    # IPsec may be identified by ESP protocol 50 and/or IKE/UDP encapsulation.
    if esp_packets:
        matched_rules.append("IPSEC-01")
        group_scores["ipsec"] += 60
        direct["ipsec"].extend(esp_packets)
        evidence.append(_evidence(
            "IPSEC-01", "ipsec", "direct",
            "ESP observed through IP protocol 50 and/or esp dissector.", esp_packets,
            {"ip_proto_50_count": sum(p.ip_proto == 50 for p in esp_packets),
             "spis": sorted({p.esp_spi for p in esp_packets if p.esp_spi}),
             "sequence_count": sum(p.esp_sequence is not None for p in esp_packets)}))
    ike_port_packets = [p for p in selected if p.udp and {500, 4500}.intersection(p.ports)
                        and (p.has_isakmp_dissector or p.has_udpencap)]
    if ike_port_packets:
        matched_rules.append("IPSEC-02")
        group_scores["ipsec"] += 50
        direct["ipsec"].extend(ike_port_packets)
        evidence.append(_evidence(
            "IPSEC-02", "ipsec", "direct",
            "ISAKMP and/or UDP encapsulation observed on UDP 500/4500.", ike_port_packets,
            {"ports": sorted({port for p in ike_port_packets for port in p.ports.intersection({500, 4500})}),
             "isakmp_versions": sorted({p.isakmp_version for p in ike_port_packets if p.isakmp_version}),
             "ispi_count": sum(bool(p.isakmp_ispi) for p in ike_port_packets),
             "rspi_count": sum(bool(p.isakmp_rspi) for p in ike_port_packets)}))

    # IAT is explicitly supporting-only and can never create a direct candidate.
    iat = _iat_stats(selected, config)
    if iat:
        near_periods = [period for period in (10.0, 25.0, 30.0)
                        if abs(iat["mean_s"] - period) <= config.iat_tolerance]
        if near_periods:
            matched_rules.append("SUPPORT-IAT")
            group_scores["supporting"] += 5
            evidence.append(_evidence(
                "SUPPORT-IAT", "supporting", "supporting_only",
                "Inter-arrival timing is near a generic keepalive period; IAT alone never establishes VPN evidence.",
                selected, {"near_periods_s": near_periods, "iat": iat}))

    # Deduplicate direct references for phase reporting.
    for key in direct:
        seen: Set[Optional[int]] = set()
        direct[key] = [p for p in direct[key] if not (p.frame in seen or seen.add(p.frame))]
    candidates: List[str] = []
    for protocol in ("openvpn", "wireguard", "ipsec"):
        if group_scores[protocol] >= config.protocol_threshold:
            candidates.append(protocol)
    total_score = sum(group_scores.values())
    if len(candidates) > 1:
        decision = "NEEDS_CORRELATION"
        warnings.append("More than one protocol has direct evidence in this capture; correlate phases/decapsulation before attribution.")
    elif candidates:
        decision = "PROTOCOL_CANDIDATE"
    elif total_score >= config.vpn_threshold:
        decision = "VPN_CANDIDATE"
    elif matched_rules:
        decision = "NEEDS_CORRELATION"
    else:
        decision = "NO_VPN_EVIDENCE"

    times = [p.time for p in selected if p.time is not None]
    duration = max(times) - min(times) if times else None
    phase_names, phase_observations = _phase_observations(selected, direct)
    ports = sorted({port for p in selected for port in p.ports})
    metrics = {
        "packet_count": len(selected), "capture_duration_s": round(duration, 9) if duration is not None else None,
        "total_frame_bytes": sum(p.frame_len or 0 for p in selected),
        "frame_lengths_observed": sorted(Counter(p.frame_len for p in selected if p.frame_len is not None).items()),
        "udp_packet_count": sum(p.udp for p in selected), "tcp_packet_count": sum(p.tcp for p in selected),
        "esp_packet_count": len(esp_packets), "openvpn_dissector_packets": len(openvpn_packets),
        "openvpn_typed_packets": len(openvpn_typed), "wg_dissector_packets": len(wg_dissector_packets),
        "wg_raw_valid_packets": len(wg_raw_packets), "isakmp_packets": len(isakmp_packets),
        "udpencap_packets": len(udpencap_vpn_packets), "iat": iat, "ports": ports,
        "protocols_observed": sorted({part for p in selected for part in p.protocols.split(":") if part}),
    }
    if not openvpn_typed and not wg_dissector_packets and not wg_raw_packets and not esp_packets and not ike_port_packets:
        warnings.append("No direct OpenVPN, WireGuard, ESP, or IKE/UDP-encapsulation rule fired.")
    return {
        "pcap": str(pcap), "label": label, "analysis_unit": "one_pcap_one_capture_session",
        "decision": decision, "protocol_candidates": candidates, "score": total_score,
        "score_groups": group_scores, "matched_rules": matched_rules, "evidence": evidence,
        "phases": phase_names, "phase_observations": phase_observations,
        "metrics": metrics, "warnings": sorted(set(warnings)), "errors": errors,
        "client_ip": client_ip,
        "rule_status": "UNCALIBRATED_INITIAL_DESIGN_RULES; descriptive evidence only",
        "tshark": tshark_meta or {},
        "requested_fields": FIELD_NAMES,
    }


def analyze_pcap(pcap: Path, config: Config, label: Optional[str] = None,
                 client_ip: Optional[str] = None, tshark_info: Optional[Tuple[str, Optional[str]]] = None) -> Dict[str, Any]:
    """Read and analyse one PCAP; return an auditable record even on field issues."""
    result: Dict[str, Any]
    if not pcap.exists():
        return {"pcap": str(pcap), "label": label, "analysis_unit": "one_pcap_one_capture_session",
                "decision": "NO_VPN_EVIDENCE", "protocol_candidates": [], "score": 0,
                "score_groups": {"openvpn": 0, "wireguard": 0, "ipsec": 0, "supporting": 0},
                "matched_rules": [], "evidence": [], "phases": [], "phase_observations": [],
                "metrics": {}, "warnings": [], "errors": [f"PCAP not found: {pcap}"],
                "client_ip": client_ip, "rule_status": "UNCALIBRATED_INITIAL_DESIGN_RULES", "tshark": {}}
    if not pcap.is_file():
        return {"pcap": str(pcap), "label": label, "analysis_unit": "one_pcap_one_capture_session",
                "decision": "NO_VPN_EVIDENCE", "protocol_candidates": [], "score": 0,
                "score_groups": {"openvpn": 0, "wireguard": 0, "ipsec": 0, "supporting": 0},
                "matched_rules": [], "evidence": [], "phases": [], "phase_observations": [],
                "metrics": {}, "warnings": [], "errors": [f"Not a regular PCAP file: {pcap}"],
                "client_ip": client_ip, "rule_status": "UNCALIBRATED_INITIAL_DESIGN_RULES", "tshark": {}}
    try:
        packets, meta = run_tshark_fields(pcap)
        meta["field_names"] = FIELD_NAMES
        if tshark_info:
            meta["version"] = tshark_info[0]
            if tshark_info[1]:
                meta["version_warning"] = tshark_info[1]
        result = analyze_packets(pcap, packets, config, label, meta, client_ip)
        if tshark_info and tshark_info[1]:
            result["warnings"].append(tshark_info[1])
            result["warnings"] = sorted(set(result["warnings"]))
        return result
    except AnalyzerError as exc:
        return {"pcap": str(pcap), "label": label, "analysis_unit": "one_pcap_one_capture_session",
                "decision": "NO_VPN_EVIDENCE", "protocol_candidates": [], "score": 0,
                "score_groups": {"openvpn": 0, "wireguard": 0, "ipsec": 0, "supporting": 0},
                "matched_rules": [], "evidence": [], "phases": [], "phase_observations": [],
                "metrics": {}, "warnings": [], "errors": [str(exc)],
                "client_ip": client_ip, "rule_status": "UNCALIBRATED_INITIAL_DESIGN_RULES", "tshark": {}}


def _find_column(fieldnames: Sequence[str], candidates: Sequence[str]) -> Optional[str]:
    normal = {name.strip().lower(): name for name in fieldnames if name}
    for candidate in candidates:
        if candidate.lower() in normal:
            return normal[candidate.lower()]
    return None


def _resolve_list_path(raw: str, list_path: Path, desktop_root: Optional[Path]) -> Optional[Path]:
    """Resolve absolute, list-relative, desktop-root-relative, or basename paths."""
    value = raw.strip()
    if not value:
        return None
    candidate = Path(value).expanduser()
    choices: List[Path] = []
    if candidate.is_absolute():
        choices.append(candidate)
    else:
        choices.extend([list_path.parent / candidate])
        if desktop_root:
            choices.append(desktop_root / candidate)
        choices.append(Path.cwd() / candidate)
    for choice in choices:
        if choice.is_file():
            return choice.resolve()
    basename = candidate.name
    roots = [desktop_root, list_path.parent]
    for root in roots:
        if root and root.exists():
            try:
                matches = list(root.rglob(basename))
            except OSError:
                matches = []
            if matches:
                return matches[0].resolve()
    return choices[0].resolve() if choices else candidate.resolve()


def read_input_list(input_list: Path, desktop_root: Optional[Path]) -> List[Tuple[Path, Optional[str]]]:
    """Read current ground_truth/annotation-style schemas without external packages."""
    if not input_list.exists():
        raise AnalyzerError(f"Input list not found: {input_list}")
    try:
        with input_list.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            fields = reader.fieldnames or []
            path_col = _find_column(fields, ("pcap", "pcap_path", "path", "file", "filename"))
            label_col = _find_column(fields, ("true_label", "label", "protocol", "primary_label", "ground_truth"))
            if not path_col:
                raise AnalyzerError("Input list must contain one of: pcap, pcap_path, path, file, filename")
            items: List[Tuple[Path, Optional[str]]] = []
            for row in reader:
                raw_path = _clean(row.get(path_col))
                if not raw_path:
                    continue
                label = _clean(row.get(label_col)) if label_col else ""
                items.append((_resolve_list_path(raw_path, input_list, desktop_root), label or None))
            return items
    except UnicodeError as exc:
        raise AnalyzerError(f"Input list is not valid UTF-8: {input_list}") from exc


def _normalise_label(label: Optional[str]) -> str:
    text = (label or "").strip().upper()
    if "OPENVPN" in text:
        return "OPENVPN"
    if "WIREGUARD" in text or text in {"WG", "WIREGUARD"}:
        return "WIREGUARD"
    if "IPSEC" in text or "IPSEC" in text.replace("-", ""):
        return "IPSEC"
    if text in {"NONE", "NO_VPN", "NO VPN", "BENIGN", "BASELINE", "HTTP", "HTTPS", "ICMP"}:
        return "NO_VPN"
    return text or "UNKNOWN"


def _predicted_label(record: Dict[str, Any]) -> str:
    candidates = [str(x).upper() for x in record.get("protocol_candidates", [])]
    return candidates[0].upper() if len(candidates) == 1 else (
        "MULTIPLE" if len(candidates) > 1 else "NO_VPN")


def evaluate(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Descriptive PCAP/session-level evaluation against supplied labels only."""
    labelled = [(r, _normalise_label(r.get("label"))) for r in records if r.get("label")]
    labels = sorted({true for _, true in labelled} | {_predicted_label(r) for r, _ in labelled})
    matrix: Dict[str, Dict[str, int]] = {true: {pred: 0 for pred in labels} for true in labels}
    for record, true in labelled:
        matrix[true][_predicted_label(record)] += 1
    per_label: Dict[str, Dict[str, Optional[float]]] = {}
    for label in labels:
        tp = matrix[label][label]
        fp = sum(matrix[other][label] for other in labels if other != label)
        fn = sum(matrix[label][other] for other in labels if other != label)
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = (2 * precision * recall / (precision + recall)
              if precision is not None and recall is not None and precision + recall else None)
        per_label[label] = {"support": sum(matrix[label].values()), "precision": precision,
                            "recall": recall, "f1": f1}
    correct = sum(matrix[label][label] for label in labels)
    total = len(labelled)
    return {
        "labelled_capture_count": total, "labels": labels, "confusion_matrix": matrix,
        "per_label": per_label, "accuracy": correct / total if total else None,
        "evaluation_scope": "one_PCAP_one_capture_session",
        "interpretation": "Descriptive comparison to the provided labels only; not a validated enterprise performance claim. Unknown/missing labels are excluded.",
    }


def _csv_value(value: Any) -> str:
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return "" if value is None else str(value)


def write_csv(path: Path, records: Sequence[Dict[str, Any]]) -> None:
    """Write one row per PCAP/session, never one row per packet."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            metrics = record.get("metrics", {})
            groups = record.get("score_groups", {})
            row = {
                "pcap": record.get("pcap"), "label": record.get("label") or "",
                "protocol_candidates": record.get("protocol_candidates", []),
                "decision": record.get("decision"), "score": record.get("score", 0),
                "score_group_openvpn": groups.get("openvpn", 0),
                "score_group_wireguard": groups.get("wireguard", 0),
                "score_group_ipsec": groups.get("ipsec", 0),
                "score_group_supporting": groups.get("supporting", 0),
                "matched_rules": record.get("matched_rules", []),
                "evidence_count": len(record.get("evidence", [])),
                "warnings": record.get("warnings", []), "errors": record.get("errors", []),
                "packet_count": metrics.get("packet_count"),
                "capture_duration_s": metrics.get("capture_duration_s"),
                "total_frame_bytes": metrics.get("total_frame_bytes"),
                "udp_packet_count": metrics.get("udp_packet_count"),
                "tcp_packet_count": metrics.get("tcp_packet_count"),
                "esp_packet_count": metrics.get("esp_packet_count"),
                "openvpn_dissector_packets": metrics.get("openvpn_dissector_packets"),
                "wg_dissector_packets": metrics.get("wg_dissector_packets"),
                "isakmp_packets": metrics.get("isakmp_packets"),
                "ports": metrics.get("ports", []), "phase_names": record.get("phases", []),
            }
            writer.writerow({key: _csv_value(row.get(key)) for key in CSV_FIELDS})


def rule_definitions(config: Config) -> List[Dict[str, Any]]:
    return [
        {"id": "OVPN-01", "category": "openvpn", "score": 60,
         "description": "Actual openvpn dissector plus observed openvpn.type and valid openvpn.opcode; required direct evidence."},
        {"id": "OVPN-SUPPORT-PORT", "category": "supporting", "score": 5,
         "description": f"UDP {config.openvpn_port}; supporting only, never sufficient alone."},
        {"id": "WG-01", "category": "wireguard", "score": 60,
         "description": "Actual wg dissector on UDP."},
        {"id": "WG-02", "category": "wireguard", "score": 50,
         "description": "Raw UDP first four bytes are a standard WireGuard type and type-specific UDP payload length; frame length alone is rejected."},
        {"id": "WG-SUPPORT-PORT", "category": "supporting", "score": 5,
         "description": f"UDP {config.wireguard_port}; supporting only, never sufficient alone."},
        {"id": "IPSEC-01", "category": "ipsec", "score": 60,
         "description": "ESP observed with IP protocol 50 and/or esp dissector."},
        {"id": "IPSEC-02", "category": "ipsec", "score": 50,
         "description": "isakmp and/or udpencap observed on UDP 500/4500."},
        {"id": "SUPPORT-IAT", "category": "supporting", "score": 5,
         "description": "IAT near generic periods; supporting only and never enough alone."},
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Phân tích session-level dấu vân tay OpenVPN/WireGuard/IPsec trong PCAP bằng TShark 4.2.2; rules are uncalibrated.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--pcap", help="Một PCAP/PCAPNG; một PCAP được xem là một capture/session.")
    source.add_argument("--input-list", help="CSV ground_truth/annotation list; one row is one PCAP/session.")
    parser.add_argument("--desktop-root", help="Root dùng để resolve pcap tương đối hoặc basename trong input-list.")
    parser.add_argument("--client-ip", help="Tuỳ chọn; chỉ giữ các packet chứa IP này nếu có mặt trong capture.")
    parser.add_argument("--out", help="Đường dẫn JSON output.")
    parser.add_argument("--csv", dest="csv_out", help="Đường dẫn CSV summary, one row per PCAP/session.")
    parser.add_argument("--evaluate", action="store_true", help="Explicitly request descriptive label evaluation (input-list mode also enables it).")
    parser.add_argument("--openvpn-port", type=int, default=DEFAULT_OPENVPN_PORT)
    parser.add_argument("--wireguard-port", type=int, default=DEFAULT_WIREGUARD_PORT)
    parser.add_argument("--iat-tolerance", type=float, default=DEFAULT_IAT_TOLERANCE_SECONDS,
                        help="Dung sai giây cho IAT supporting rule.")
    parser.add_argument("--iat-min-intervals", type=int, default=DEFAULT_IAT_MIN_INTERVALS)
    parser.add_argument("--protocol-threshold", type=int, default=DEFAULT_PROTOCOL_THRESHOLD)
    parser.add_argument("--vpn-threshold", type=int, default=DEFAULT_VPN_THRESHOLD)
    parser.add_argument("--list-rules", action="store_true", help="In rules/weights (UNCALIBRATED) rồi thoát.")
    parser.add_argument("--version", action="version", version=f"vpn_fingerprint_analyzer.py {VERSION}")
    return parser


def _default_output_for(pcap: Optional[str], suffix: str) -> Path:
    stem = Path(pcap).stem if pcap else "vpn_fingerprint_report"
    return Path(f"{stem}{suffix}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = Config(args.openvpn_port, args.wireguard_port, args.iat_tolerance,
                    args.iat_min_intervals, args.protocol_threshold, args.vpn_threshold)
    if args.list_rules:
        print("VPN fingerprint rules (UNCALIBRATED_INITIAL_DESIGN_RULES):")
        for rule in rule_definitions(config):
            print(f"{rule['id']:<20} score={rule['score']:>2} [{rule['category']}] {rule['description']}")
        print("Decisions: NO_VPN_EVIDENCE | VPN_CANDIDATE | PROTOCOL_CANDIDATE | NEEDS_CORRELATION")
        print("IAT and ports are supporting only; no frame length alone can establish WireGuard.")
        return 0
    if not args.pcap and not args.input_list:
        parser.error("supply exactly one of --pcap PATH or --input-list CSV")
    if args.pcap and not Path(args.pcap).exists():
        # Analyze path anyway to emit auditable JSON error; main exits partial/error below.
        pass
    try:
        tshark_info = tshark_version()
        if args.input_list:
            desktop_root = Path(args.desktop_root).expanduser().resolve() if args.desktop_root else None
            items = read_input_list(Path(args.input_list).expanduser().resolve(), desktop_root)
        else:
            items = [(Path(args.pcap).expanduser().resolve(), None)]
        records = [analyze_pcap(path, config, label, args.client_ip, tshark_info)
                   for path, label in items]
        report: Dict[str, Any] = {
            "tool": "vpn_fingerprint_analyzer.py", "version": VERSION,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "analysis_unit": "one_pcap_one_capture_session",
            "tshark_expected": EXPECTED_TSHARK_VERSION,
            "tshark_available": tshark_info[0], "configuration": config.as_dict(),
            "rules": rule_definitions(config), "capture_count": len(records),
            "captures": records,
            "evaluation": evaluate(records) if args.input_list or args.evaluate else None,
            "limitations": [
                "Rules and weights are uncalibrated initial design rules; evaluation is descriptive on supplied labels only.",
                "A positive candidate is not proof of VPN use, a user, a violation, or a website; encrypted/obfuscated traffic may be missed.",
                "The analyzer does not decrypt payloads and does not make packet-level samples.",
                "IAT, port numbers, and frame lengths are supporting/context evidence only under the stated rules.",
            ],
        }
        json_path = Path(args.out).expanduser() if args.out else _default_output_for(args.pcap, ".json")
        json_path.parent.mkdir(parents=True, exist_ok=True)
        with json_path.open("w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        csv_path = (Path(args.csv_out).expanduser() if args.csv_out
                    else _default_output_for(args.pcap, ".csv"))
        write_csv(csv_path, records)
        print(json.dumps({"json": str(json_path), "csv": str(csv_path) if csv_path else None,
                          "captures": len(records),
                          "decisions": Counter(r.get("decision") for r in records),
                          "errors": sum(bool(r.get("errors")) for r in records)},
                         ensure_ascii=False))
        return 5 if any(r.get("errors") for r in records) else 0
    except AnalyzerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"output error: {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
