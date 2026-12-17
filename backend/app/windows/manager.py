"""Event-time WindowManager producing tumbling 5s and sliding 60s WindowFeatures."""

from __future__ import annotations

import math
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field

from app.features.ewma import BaselineTracker
from app.features.extractors import (
    UDP_REFLECTOR_PORTS,
    compute_iat_and_periodicity,
    compute_size_stats,
    dns_lexical_features,
    extract_registered_domain,
    shannon_entropy_counts,
)
from app.flows.table import FlowRecord
from app.schemas.packet import TH_ACK, TH_FIN, TH_RST, TH_SYN, ParsedPacket
from app.schemas.window import WindowFeatures, WindowScope, WindowType

_ALL_SCOPES: tuple[WindowScope, ...] = ("global", "src", "dst", "pair_port")
_MAX_TIMESTAMPS_PER_BUCKET = 512
_MAX_FLOW_IDS_PER_BUCKET = 50
_MAX_DNS_SAMPLE = 25


@dataclass(slots=True)
class _ScopeBucket:
    """Mutable per-scope accumulator inside a single 5s sub-bucket."""

    scope: WindowScope
    scope_key: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None

    first_ts: float = math.inf
    last_ts: float = -math.inf
    last_ingest_ts: float | None = None

    packet_count: int = 0
    byte_count: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    other_packets: int = 0

    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    syn_only_count: int = 0

    src_ip_counts: Counter[str] = field(default_factory=Counter)
    dst_ips: set[str] = field(default_factory=set)
    dst_ports: set[int] = field(default_factory=set)
    targets: set[tuple[str, int]] = field(default_factory=set)

    udp_reflector_packets: int = 0
    udp_reflector_bytes: int = 0
    udp_reflector_ports: set[int] = field(default_factory=set)

    reverse_seen: bool = False
    dns_responses_seen: bool = False

    timestamps: list[float] = field(default_factory=list)
    sizes: list[int] = field(default_factory=list)
    dst_port_counts: Counter[int] = field(default_factory=Counter)
    flow_ids: list[str] = field(default_factory=list)
    _flow_id_set: set[str] = field(default_factory=set)

    dns_query_count: int = 0
    dns_response_count: int = 0
    dns_nxdomain_count: int = 0
    dns_txt_null_any_count: int = 0
    dns_entropies: list[float] = field(default_factory=list)
    dns_ngrams: list[float] = field(default_factory=list)
    dns_max_label_len: int = 0
    dns_max_qname_len: int = 0
    dns_max_subdomain_depth: int = 0
    dns_max_digit_ratio: float = 0.0
    dns_reg_domain_counts: Counter[str] = field(default_factory=Counter)
    dns_suspicious_qnames: list[str] = field(default_factory=list)
    dns_qnames_sample: list[str] = field(default_factory=list)

    tls_client_hello_count: int = 0
    tls_server_hello_count: int = 0
    tls_ja3_hashes: list[str] = field(default_factory=list)
    tls_ja3s_hashes: list[str] = field(default_factory=list)
    tls_ja4_hashes: list[str] = field(default_factory=list)
    tls_snis: list[str] = field(default_factory=list)
    quic_packet_count: int = 0

    def add_packet(
        self,
        pkt: ParsedPacket,
        flow: FlowRecord | None,
        *,
        reverse_seen_override: bool = False,
    ) -> None:
        if pkt.ts < self.first_ts:
            self.first_ts = pkt.ts
        if pkt.ts > self.last_ts:
            self.last_ts = pkt.ts
        if pkt.ingest_ts is not None:
            self.last_ingest_ts = pkt.ingest_ts

        self.packet_count += 1
        self.byte_count += pkt.length

        if pkt.proto == "TCP":
            self.tcp_packets += 1
            if pkt.tcp_flags is not None:
                has_syn = (pkt.tcp_flags & TH_SYN) != 0
                has_ack = (pkt.tcp_flags & TH_ACK) != 0
                if has_syn:
                    self.syn_count += 1
                    if not has_ack:
                        self.syn_only_count += 1
                if has_ack:
                    self.ack_count += 1
                if pkt.tcp_flags & TH_FIN:
                    self.fin_count += 1
                if pkt.tcp_flags & TH_RST:
                    self.rst_count += 1
        elif pkt.proto == "UDP":
            self.udp_packets += 1
            if (
                pkt.src_port in UDP_REFLECTOR_PORTS
                and pkt.length >= 256
                and pkt.src_port is not None
            ):
                self.udp_reflector_packets += 1
                self.udp_reflector_bytes += pkt.length
                self.udp_reflector_ports.add(pkt.src_port)
        else:
            self.other_packets += 1

        if len(self.src_ip_counts) < 4096 or pkt.src_ip in self.src_ip_counts:
            self.src_ip_counts[pkt.src_ip] += 1
        if len(self.dst_ips) < 4096:
            self.dst_ips.add(pkt.dst_ip)
        if pkt.dst_port is not None:
            if len(self.dst_ports) < 4096:
                self.dst_ports.add(pkt.dst_port)
            if len(self.targets) < 4096:
                self.targets.add((pkt.dst_ip, pkt.dst_port))
            if len(self.dst_port_counts) < 256 or pkt.dst_port in self.dst_port_counts:
                self.dst_port_counts[pkt.dst_port] += 1

        if reverse_seen_override or (flow is not None and flow.reverse_seen):
            self.reverse_seen = True

        if (
            flow is not None
            and flow.flow_id not in self._flow_id_set
            and len(self.flow_ids) < _MAX_FLOW_IDS_PER_BUCKET
        ):
            self._flow_id_set.add(flow.flow_id)
            self.flow_ids.append(flow.flow_id)

        if len(self.timestamps) < _MAX_TIMESTAMPS_PER_BUCKET:
            self.timestamps.append(pkt.ts)
            self.sizes.append(pkt.length)

        if pkt.dns is not None:
            if pkt.dns.is_response:
                self.dns_response_count += 1
                self.dns_responses_seen = True
                if pkt.dns.rcode == 3:
                    self.dns_nxdomain_count += 1
            else:
                self.dns_query_count += 1
                if pkt.dns.qtype in (16, 10, 255):  # TXT=16, NULL=10, ANY=255
                    self.dns_txt_null_any_count += 1
                if pkt.dns.qname:
                    lex = dns_lexical_features(pkt.dns.qname)
                    ent = float(lex["entropy"])
                    ng = float(lex["ngram_anomaly"])
                    lbl_len = int(lex["max_label_len"])
                    q_len = int(lex["qname_len"])
                    depth = int(lex["subdomain_depth"])
                    dig = float(lex["digit_ratio"])

                    if len(self.dns_entropies) < _MAX_TIMESTAMPS_PER_BUCKET:
                        self.dns_entropies.append(ent)
                        self.dns_ngrams.append(ng)
                    self.dns_max_label_len = max(self.dns_max_label_len, lbl_len)
                    self.dns_max_qname_len = max(self.dns_max_qname_len, q_len)
                    self.dns_max_subdomain_depth = max(self.dns_max_subdomain_depth, depth)
                    self.dns_max_digit_ratio = max(self.dns_max_digit_ratio, dig)

                    reg_dom = extract_registered_domain(pkt.dns.qname)
                    if (
                        len(self.dns_reg_domain_counts) < 2048
                        or reg_dom in self.dns_reg_domain_counts
                    ):
                        self.dns_reg_domain_counts[reg_dom] += 1

                    cleaned_q = pkt.dns.qname.strip(".")
                    if len(self.dns_qnames_sample) < _MAX_DNS_SAMPLE:
                        self.dns_qnames_sample.append(cleaned_q)
                    is_suspicious = ent >= 3.2 or lbl_len >= 24 or depth >= 3 or dig >= 0.3
                    if (
                        is_suspicious
                        and len(self.dns_suspicious_qnames) < _MAX_DNS_SAMPLE
                        and cleaned_q not in self.dns_suspicious_qnames
                    ):
                        self.dns_suspicious_qnames.append(cleaned_q)

        if pkt.tls is not None:
            if pkt.tls.is_client_hello:
                self.tls_client_hello_count += 1
            if pkt.tls.is_server_hello:
                self.tls_server_hello_count += 1
            if (
                pkt.tls.ja3
                and pkt.tls.ja3 not in self.tls_ja3_hashes
                and len(self.tls_ja3_hashes) < 32
            ):
                self.tls_ja3_hashes.append(pkt.tls.ja3)
            if (
                pkt.tls.ja3s
                and pkt.tls.ja3s not in self.tls_ja3s_hashes
                and len(self.tls_ja3s_hashes) < 32
            ):
                self.tls_ja3s_hashes.append(pkt.tls.ja3s)
            if (
                pkt.tls.ja4
                and pkt.tls.ja4 not in self.tls_ja4_hashes
                and len(self.tls_ja4_hashes) < 32
            ):
                self.tls_ja4_hashes.append(pkt.tls.ja4)
            if pkt.tls.sni and pkt.tls.sni not in self.tls_snis and len(self.tls_snis) < 32:
                self.tls_snis.append(pkt.tls.sni)

        if pkt.quic is not None and pkt.quic.present:
            self.quic_packet_count += 1


class _BoundedScopeMap:
    """LRU-bounded store of _ScopeBucket entries for one scope within a 5s sub-bucket."""

    def __init__(self, max_keys: int) -> None:
        self.max_keys = max_keys
        self._buckets: OrderedDict[str, _ScopeBucket] = OrderedDict()
        self.evictions = 0

    def get_or_create(
        self,
        scope: WindowScope,
        key: str,
        *,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        dst_port: int | None = None,
    ) -> _ScopeBucket:
        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) >= self.max_keys:
                self._buckets.popitem(last=False)
                self.evictions += 1
            bucket = _ScopeBucket(
                scope=scope,
                scope_key=key,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
            )
            self._buckets[key] = bucket
        else:
            self._buckets.move_to_end(key)
        return bucket

    def values(self) -> list[_ScopeBucket]:
        return list(self._buckets.values())


@dataclass
class _SubBucket:
    """One 5-second event-time slice containing all four scopes."""

    start_ts: float
    end_ts: float
    max_keys_per_scope: int
    scopes: dict[WindowScope, _BoundedScopeMap] = field(init=False)
    bytes_sent_by_ip: Counter[str] = field(default_factory=Counter)
    bytes_recv_by_ip: Counter[str] = field(default_factory=Counter)
    pair_bytes: Counter[tuple[str, str]] = field(default_factory=Counter)

    def __post_init__(self) -> None:
        self.scopes = {
            "global": _BoundedScopeMap(1),
            "src": _BoundedScopeMap(self.max_keys_per_scope),
            "dst": _BoundedScopeMap(self.max_keys_per_scope),
            "pair_port": _BoundedScopeMap(self.max_keys_per_scope),
        }

    def total_evictions(self) -> int:
        return sum(m.evictions for m in self.scopes.values())


class WindowManager:
    """Event-time tumbling (5s) and sliding (60s) window aggregator with bounded memory."""

    def __init__(
        self,
        *,
        tumbling_sec: float = 5.0,
        sliding_sec: float = 60.0,
        max_keys_per_scope: int = 2000,
        baseline_tracker: BaselineTracker | None = None,
    ) -> None:
        if tumbling_sec <= 0 or sliding_sec < tumbling_sec:
            raise ValueError("Require 0 < tumbling_sec <= sliding_sec")
        self.tumbling_sec = tumbling_sec
        self.sliding_sec = sliding_sec
        self.max_sub_buckets = max(1, int(round(sliding_sec / tumbling_sec)))
        self.max_keys_per_scope = max_keys_per_scope
        self.baselines = baseline_tracker or BaselineTracker()

        self._current: _SubBucket | None = None
        self._history: deque[_SubBucket] = deque(maxlen=self.max_sub_buckets)
        self.scope_evictions = 0
        self.windows_emitted = 0

    def _align_start(self, ts: float) -> float:
        return math.floor(ts / self.tumbling_sec) * self.tumbling_sec

    def update(self, pkt: ParsedPacket, flow: FlowRecord | None = None) -> list[WindowFeatures]:
        """Ingest one ParsedPacket at its capture timestamp and return any completed windows."""
        emitted: list[WindowFeatures] = []
        if self._current is None:
            start = self._align_start(pkt.ts)
            self._current = _SubBucket(start, start + self.tumbling_sec, self.max_keys_per_scope)

        # Advance window when event time crosses current bucket end
        while pkt.ts >= self._current.end_ts:
            emitted.extend(self._close_current_bucket())
            next_start = self._current.end_ts
            # Fast-forward empty gaps without allocating empty sub-buckets when gap > sliding_sec
            if pkt.ts - next_start >= self.sliding_sec:
                self._history.clear()
                next_start = self._align_start(pkt.ts)
            self._current = _SubBucket(
                next_start, next_start + self.tumbling_sec, self.max_keys_per_scope
            )

        cur = self._current
        if len(cur.bytes_sent_by_ip) < 8192 or pkt.src_ip in cur.bytes_sent_by_ip:
            cur.bytes_sent_by_ip[pkt.src_ip] += pkt.length
        if len(cur.bytes_recv_by_ip) < 8192 or pkt.dst_ip in cur.bytes_recv_by_ip:
            cur.bytes_recv_by_ip[pkt.dst_ip] += pkt.length
        pair_key = (pkt.src_ip, pkt.dst_ip)
        if len(cur.pair_bytes) < 8192 or pair_key in cur.pair_bytes:
            cur.pair_bytes[pair_key] += pkt.length

        reverse_in_cur = (
            cur.bytes_sent_by_ip.get(pkt.dst_ip, 0) > 0
            and cur.bytes_recv_by_ip.get(pkt.src_ip, 0) > 0
        )

        g_bucket = cur.scopes["global"].get_or_create("global", "global")
        g_bucket.add_packet(pkt, flow, reverse_seen_override=reverse_in_cur)

        s_bucket = cur.scopes["src"].get_or_create("src", pkt.src_ip, src_ip=pkt.src_ip)
        s_bucket.add_packet(pkt, flow, reverse_seen_override=reverse_in_cur)

        d_bucket = cur.scopes["dst"].get_or_create("dst", pkt.dst_ip, dst_ip=pkt.dst_ip)
        d_bucket.add_packet(pkt, flow, reverse_seen_override=reverse_in_cur)

        dport = pkt.dst_port or 0
        pp_key = f"{pkt.src_ip}->{pkt.dst_ip}:{dport}"
        pp_bucket = cur.scopes["pair_port"].get_or_create(
            "pair_port",
            pp_key,
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            dst_port=dport,
        )
        pp_bucket.add_packet(pkt, flow, reverse_seen_override=reverse_in_cur)

        return emitted

    def flush(self) -> list[WindowFeatures]:
        """Flush any active partial sub-bucket at end of stream."""
        if self._current is None:
            return []
        emitted = self._close_current_bucket()
        self._current = None
        return emitted

    def _close_current_bucket(self) -> list[WindowFeatures]:
        assert self._current is not None
        cur = self._current
        self.scope_evictions += cur.total_evictions()

        out: list[WindowFeatures] = []
        # 1) Emit tumbling 5s windows for the completed sub-bucket
        for scope in _ALL_SCOPES:
            for sb in cur.scopes[scope].values():
                wf = self._finalize_features(
                    window_type="tumbling_5s",
                    buckets=[sb],
                    window_start=cur.start_ts,
                    window_end=cur.end_ts,
                    sent_counter=cur.bytes_sent_by_ip,
                    recv_counter=cur.bytes_recv_by_ip,
                    pair_counter=cur.pair_bytes,
                    update_baselines=True,
                )
                out.append(wf)

        # 2) Append to sliding 60s history and emit sliding 60s windows
        self._history.append(cur)
        win_end = cur.end_ts
        win_start = max(self._history[0].start_ts, win_end - self.sliding_sec)
        relevant = [b for b in self._history if b.end_ts > win_start]

        agg_sent: Counter[str] = Counter()
        agg_recv: Counter[str] = Counter()
        agg_pairs: Counter[tuple[str, str]] = Counter()
        for b in relevant:
            agg_sent.update(b.bytes_sent_by_ip)
            agg_recv.update(b.bytes_recv_by_ip)
            agg_pairs.update(b.pair_bytes)

        cur_global_vals = cur.scopes["global"].values()
        trigger_ingest_ts = cur_global_vals[0].last_ingest_ts if cur_global_vals else None

        for scope in _ALL_SCOPES:
            grouped: OrderedDict[str, list[_ScopeBucket]] = OrderedDict()
            for sub in relevant:
                for sb in sub.scopes[scope].values():
                    if sb.scope_key not in grouped:
                        if len(grouped) >= self.max_keys_per_scope and scope != "global":
                            continue
                        grouped[sb.scope_key] = []
                    grouped[sb.scope_key].append(sb)

            for buckets in grouped.values():
                wf = self._finalize_features(
                    window_type="sliding_60s",
                    buckets=buckets,
                    window_start=win_start,
                    window_end=win_end,
                    sent_counter=agg_sent,
                    recv_counter=agg_recv,
                    pair_counter=agg_pairs,
                    update_baselines=False,
                    trigger_ingest_ts=trigger_ingest_ts,
                )
                out.append(wf)

        self.windows_emitted += len(out)
        return out

    def _finalize_features(
        self,
        *,
        window_type: WindowType,
        buckets: list[_ScopeBucket],
        window_start: float,
        window_end: float,
        sent_counter: Counter[str],
        recv_counter: Counter[str],
        pair_counter: Counter[tuple[str, str]],
        update_baselines: bool,
        trigger_ingest_ts: float | None = None,
    ) -> WindowFeatures:
        first = buckets[0]
        duration = max(1e-6, window_end - window_start)

        packet_count = sum(b.packet_count for b in buckets)
        byte_count = sum(b.byte_count for b in buckets)
        tcp_packets = sum(b.tcp_packets for b in buckets)
        udp_packets = sum(b.udp_packets for b in buckets)
        other_packets = sum(b.other_packets for b in buckets)

        syn_count = sum(b.syn_count for b in buckets)
        ack_count = sum(b.ack_count for b in buckets)
        fin_count = sum(b.fin_count for b in buckets)
        rst_count = sum(b.rst_count for b in buckets)
        syn_only_count = sum(b.syn_only_count for b in buckets)

        syn_only_ratio = (syn_only_count / tcp_packets) if tcp_packets > 0 else 0.0
        ack_to_syn_ratio = (ack_count / syn_only_count) if syn_only_count > 0 else None

        src_counts: Counter[str] = Counter()
        dst_ips: set[str] = set()
        dst_ports: set[int] = set()
        targets: set[tuple[str, int]] = set()
        dport_counts: Counter[int] = Counter()
        reflector_ports: set[int] = set()
        timestamps: list[float] = []
        sizes: list[int] = []
        flow_ids: list[str] = []
        seen_fids: set[str] = set()

        dns_query_count = 0
        dns_response_count = 0
        dns_nxdomain_count = 0
        dns_txt_null_any_count = 0
        dns_entropies: list[float] = []
        dns_ngrams: list[float] = []
        dns_max_label_len = 0
        dns_max_qname_len = 0
        dns_max_subdomain_depth = 0
        dns_max_digit_ratio = 0.0
        dns_reg_domains: Counter[str] = Counter()
        dns_suspicious: list[str] = []
        dns_sample: list[str] = []

        first_ts = math.inf
        last_ts = -math.inf
        last_ingest_ts: float | None = None
        reverse_seen = False
        dns_responses_seen = False
        udp_reflector_packets = 0
        udp_reflector_bytes = 0
        tls_ch_count = 0
        tls_sh_count = 0
        tls_ja3: list[str] = []
        tls_ja3s: list[str] = []
        tls_ja4: list[str] = []
        tls_snis: list[str] = []
        quic_packets = 0

        for b in buckets:
            first_ts = min(first_ts, b.first_ts)
            last_ts = max(last_ts, b.last_ts)
            if b.last_ingest_ts is not None:
                last_ingest_ts = b.last_ingest_ts
            reverse_seen = reverse_seen or b.reverse_seen
            dns_responses_seen = dns_responses_seen or b.dns_responses_seen

            src_counts.update(b.src_ip_counts)
            dst_ips.update(b.dst_ips)
            dst_ports.update(b.dst_ports)
            targets.update(b.targets)
            dport_counts.update(b.dst_port_counts)
            reflector_ports.update(b.udp_reflector_ports)

            udp_reflector_packets += b.udp_reflector_packets
            udp_reflector_bytes += b.udp_reflector_bytes

            if len(timestamps) < _MAX_TIMESTAMPS_PER_BUCKET:
                rem = _MAX_TIMESTAMPS_PER_BUCKET - len(timestamps)
                timestamps.extend(b.timestamps[:rem])
                sizes.extend(b.sizes[:rem])

            for fid in b.flow_ids:
                if fid not in seen_fids and len(flow_ids) < _MAX_FLOW_IDS_PER_BUCKET:
                    seen_fids.add(fid)
                    flow_ids.append(fid)

            dns_query_count += b.dns_query_count
            dns_response_count += b.dns_response_count
            dns_nxdomain_count += b.dns_nxdomain_count
            dns_txt_null_any_count += b.dns_txt_null_any_count
            dns_entropies.extend(b.dns_entropies)
            dns_ngrams.extend(b.dns_ngrams)
            dns_max_label_len = max(dns_max_label_len, b.dns_max_label_len)
            dns_max_qname_len = max(dns_max_qname_len, b.dns_max_qname_len)
            dns_max_subdomain_depth = max(dns_max_subdomain_depth, b.dns_max_subdomain_depth)
            dns_max_digit_ratio = max(dns_max_digit_ratio, b.dns_max_digit_ratio)
            dns_reg_domains.update(b.dns_reg_domain_counts)
            for q in b.dns_suspicious_qnames:
                if q not in dns_suspicious and len(dns_suspicious) < _MAX_DNS_SAMPLE:
                    dns_suspicious.append(q)
            for q in b.dns_qnames_sample:
                if len(dns_sample) < _MAX_DNS_SAMPLE:
                    dns_sample.append(q)

            tls_ch_count += b.tls_client_hello_count
            tls_sh_count += b.tls_server_hello_count
            for h in b.tls_ja3_hashes:
                if h not in tls_ja3 and len(tls_ja3) < 32:
                    tls_ja3.append(h)
            for h in b.tls_ja3s_hashes:
                if h not in tls_ja3s and len(tls_ja3s) < 32:
                    tls_ja3s.append(h)
            for h in b.tls_ja4_hashes:
                if h not in tls_ja4 and len(tls_ja4) < 32:
                    tls_ja4.append(h)
            for s in b.tls_snis:
                if s not in tls_snis and len(tls_snis) < 32:
                    tls_snis.append(s)
            quic_packets += b.quic_packet_count

        if trigger_ingest_ts is not None:
            last_ingest_ts = (
                max(last_ingest_ts, trigger_ingest_ts)
                if last_ingest_ts is not None
                else trigger_ingest_ts
            )

        pps = packet_count / duration
        bps = (byte_count * 8.0) / duration
        unique_targets = max(len(targets), len(dst_ips))
        packets_per_target = packet_count / max(unique_targets, 1)

        iat_info = compute_iat_and_periodicity(timestamps)
        sz_mean, sz_std, sz_cv = compute_size_stats(sizes)

        nxdomain_rate = (
            (dns_nxdomain_count / dns_response_count) if dns_response_count > 0 else None
        )
        txt_ratio = (dns_txt_null_any_count / dns_query_count) if dns_query_count > 0 else 0.0
        max_ent = max(dns_entropies) if dns_entropies else 0.0
        mean_ent = (sum(dns_entropies) / len(dns_entropies)) if dns_entropies else 0.0
        mean_ng = (sum(dns_ngrams) / len(dns_ngrams)) if dns_ngrams else 0.0
        max_reg_q = max(dns_reg_domains.values()) if dns_reg_domains else 0

        # Directional byte ratios (especially for src/dst/pair_port scopes)
        outbound_bytes = byte_count
        inbound_bytes = 0
        outbound_inbound_ratio: float | None = None
        if first.scope == "src" and first.src_ip is not None:
            outbound_bytes = sent_counter.get(first.src_ip, byte_count)
            inbound_bytes = recv_counter.get(first.src_ip, 0)
            if inbound_bytes > 0:
                outbound_inbound_ratio = outbound_bytes / inbound_bytes
                reverse_seen = True
        elif first.scope == "dst" and first.dst_ip is not None:
            inbound_bytes = sent_counter.get(first.dst_ip, 0)
            outbound_bytes = recv_counter.get(first.dst_ip, byte_count)
            if inbound_bytes > 0:
                reverse_seen = True
        elif first.scope == "pair_port" and first.src_ip is not None and first.dst_ip is not None:
            outbound_bytes = pair_counter.get((first.src_ip, first.dst_ip), byte_count)
            inbound_bytes = pair_counter.get((first.dst_ip, first.src_ip), 0)
            if inbound_bytes > 0:
                outbound_inbound_ratio = outbound_bytes / inbound_bytes
                reverse_seen = True

        # EWMA baseline update/lookup
        b_warmed = False
        b_pps_mean: float | None = None
        b_pps_z = 0.0
        b_bps_mean: float | None = None
        b_bps_z = 0.0
        b_ratio_mean: float | None = None
        b_ratio_z = 0.0
        sub_pps_z = 0.0

        if update_baselines:
            if first.scope == "global":
                pm, pz, bm, bz, w = self.baselines.observe_global(pps, bps)
                b_warmed = w
                b_pps_mean = pm if w else None
                b_pps_z = pz
                b_bps_mean = bm if w else None
                b_bps_z = bz
            elif first.scope in ("src", "dst"):
                host = first.src_ip if first.scope == "src" else first.dst_ip
                if host is not None:
                    res = self.baselines.observe_host(host, pps, bps, outbound_inbound_ratio)
                    b_warmed = bool(res["warmed_up"])
                    b_pps_mean = res["pps_mean"]
                    b_pps_z = float(res["pps_zscore"] or 0.0)
                    b_bps_mean = res["bps_mean"]
                    b_bps_z = float(res["bps_zscore"] or 0.0)
                    b_ratio_mean = res["ratio_mean"]
                    b_ratio_z = float(res["ratio_zscore"] or 0.0)
                    sub_pps_z = float(res["subnet_pps_zscore"] or 0.0)
        else:
            # Read-only baseline comparison for sliding_60s without double-counting samples
            if first.scope == "global" and self.baselines.global_pps.warmed_up:
                b_warmed = True
                b_pps_mean = self.baselines.global_pps.mean
                b_pps_z = self.baselines.global_pps.zscore(pps)
                b_bps_mean = self.baselines.global_bps.mean
                b_bps_z = self.baselines.global_bps.zscore(bps)
            elif first.scope in ("src", "dst", "pair_port"):
                host = first.dst_ip if first.scope == "dst" else first.src_ip
                if host is not None:
                    hp = self.baselines.host_pps.get(host)
                    hb = self.baselines.host_bps.get(host)
                    hr = self.baselines.host_byte_ratio.get(host)
                    if hp is not None and hb is not None and hp.warmed_up and hb.warmed_up:
                        b_warmed = True
                        b_pps_mean = hp.mean
                        b_pps_z = hp.zscore(pps)
                        b_bps_mean = hb.mean
                        b_bps_z = hb.zscore(bps)
                    if hr is not None and hr.warmed_up and outbound_inbound_ratio is not None:
                        b_ratio_mean = hr.mean
                        b_ratio_z = hr.zscore(outbound_inbound_ratio)

        common_ports = tuple(port for port, _ in dport_counts.most_common(5))
        extra_meta: dict[str, float | int | str] = {}
        if src_counts:
            extra_meta["top_src"] = src_counts.most_common(1)[0][0]

        return WindowFeatures(
            window_type=window_type,
            scope=first.scope,
            scope_key=first.scope_key,
            window_start=window_start,
            window_end=window_end,
            duration_sec=duration,
            src_ip=first.src_ip,
            dst_ip=first.dst_ip,
            dst_port=first.dst_port,
            first_ts=first_ts if first_ts < math.inf else window_start,
            last_ts=last_ts if last_ts > -math.inf else window_end,
            last_packet_ingest_ts=last_ingest_ts,
            contributing_flow_ids=tuple(flow_ids),
            packet_count=packet_count,
            byte_count=byte_count,
            pps=pps,
            bps=bps,
            tcp_packets=tcp_packets,
            udp_packets=udp_packets,
            other_packets=other_packets,
            syn_count=syn_count,
            ack_count=ack_count,
            fin_count=fin_count,
            rst_count=rst_count,
            syn_only_count=syn_only_count,
            syn_only_ratio=syn_only_ratio,
            ack_to_syn_ratio=ack_to_syn_ratio,
            src_ip_entropy=shannon_entropy_counts(src_counts),
            unique_src_ips=len(src_counts),
            unique_dst_ips=len(dst_ips),
            unique_dst_ports=len(dst_ports),
            unique_targets=unique_targets,
            packets_per_target=packets_per_target,
            udp_reflector_packets=udp_reflector_packets,
            udp_reflector_bytes=udp_reflector_bytes,
            udp_reflector_ports=tuple(sorted(reflector_ports)),
            reverse_seen=reverse_seen,
            dns_responses_seen=dns_responses_seen,
            iat_count=int(iat_info["iat_count"] or 0),
            iat_mean=float(iat_info["iat_mean"] or 0.0),
            iat_stddev=float(iat_info["iat_stddev"] or 0.0),
            iat_cv=float(iat_info["iat_cv"] or 0.0),
            iat_mad=float(iat_info["iat_mad"] or 0.0),
            iat_dominant_period=(
                float(iat_info["dominant_period"])
                if iat_info["dominant_period"] is not None
                else None
            ),
            iat_periodicity_score=float(iat_info["periodicity_score"] or 0.0),
            pkt_size_mean=sz_mean,
            pkt_size_stddev=sz_std,
            pkt_size_cv=sz_cv,
            common_dst_ports=common_ports,
            dns_query_count=dns_query_count,
            dns_response_count=dns_response_count,
            dns_nxdomain_count=dns_nxdomain_count,
            dns_nxdomain_rate=nxdomain_rate,
            dns_txt_null_any_count=dns_txt_null_any_count,
            dns_txt_null_any_ratio=txt_ratio,
            dns_max_entropy=max_ent,
            dns_mean_entropy=mean_ent,
            dns_max_label_len=dns_max_label_len,
            dns_max_qname_len=dns_max_qname_len,
            dns_max_subdomain_depth=dns_max_subdomain_depth,
            dns_max_digit_ratio=dns_max_digit_ratio,
            dns_mean_ngram_score=mean_ng,
            dns_max_queries_per_reg_domain=max_reg_q,
            dns_suspicious_qnames=tuple(dns_suspicious),
            dns_qnames_sample=tuple(dns_sample),
            outbound_bytes=outbound_bytes,
            inbound_bytes=inbound_bytes,
            outbound_inbound_ratio=outbound_inbound_ratio,
            tls_client_hello_count=tls_ch_count,
            tls_server_hello_count=tls_sh_count,
            tls_ja3_hashes=tuple(tls_ja3),
            tls_ja3s_hashes=tuple(tls_ja3s),
            tls_ja4_hashes=tuple(tls_ja4),
            tls_snis=tuple(tls_snis),
            quic_packet_count=quic_packets,
            baseline_warmed_up=b_warmed,
            baseline_pps_mean=b_pps_mean,
            baseline_pps_zscore=b_pps_z,
            baseline_bps_mean=b_bps_mean,
            baseline_bps_zscore=b_bps_z,
            baseline_ratio_mean=b_ratio_mean,
            baseline_ratio_zscore=b_ratio_z,
            subnet_baseline_pps_zscore=sub_pps_z,
            extra=extra_meta,
        )
