"""Core black-box Mealy L* active learner, Chow W-Method equivalence oracle,
and standalone clean-room Python synthesizer (pure Python 3 stdlib, 0 deps).
"""

from __future__ import annotations

import hashlib
import json
import keyword
import random
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize object into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    """Compute SHA-256 hex digest of canonical JSON representation."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


class BlackBoxProtocolOracle:
    """Black-box Mealy oracle exposing ONLY ``reset()`` and ``step(symbol) -> output``."""

    __slots__ = ("name", "alphabet", "_reset_fn", "_step_fn")

    def __init__(
        self,
        name: str,
        alphabet: Sequence[str],
        reset_fn: Callable[[], None],
        step_fn: Callable[[str], str],
    ) -> None:
        alpha = tuple(dict.fromkeys(str(sym) for sym in alphabet))
        if not alpha:
            raise ValueError("Oracle alphabet must be non-empty")
        self.name = str(name)
        self.alphabet = alpha
        self._reset_fn = reset_fn
        self._step_fn = step_fn

    def reset(self) -> None:
        """Reset the black-box machine to its hidden initial state."""
        self._reset_fn()

    def step(self, symbol: str) -> str:
        """Feed one input symbol to the black-box oracle and return its output symbol."""
        if symbol not in self.alphabet:
            raise ValueError(f"Unknown input symbol {symbol!r} for oracle {self.name!r}")
        return self._step_fn(symbol)


def create_closure_oracle(
    name: str,
    alphabet: Sequence[str],
    initial_state: str,
    transitions: Mapping[str, Mapping[str, Tuple[str, str]]],
) -> BlackBoxProtocolOracle:
    """Construct a closure-isolated BlackBoxProtocolOracle from a transition mapping."""
    alpha = tuple(alphabet)
    frozen_trans: Dict[str, Dict[str, Tuple[str, str]]] = {}
    for st, edges in transitions.items():
        if set(edges.keys()) != set(alpha):
            raise ValueError(f"{name}: state {st!r} missing alphabet symbols")
        frozen_trans[st] = {sym: (nxt, out) for sym, (nxt, out) in edges.items()}

    if initial_state not in frozen_trans:
        raise ValueError(f"{name}: initial_state {initial_state!r} not in transitions")

    state_box = [initial_state]

    def _reset() -> None:
        state_box[0] = initial_state

    def _step(symbol: str) -> str:
        nxt, out = frozen_trans[state_box[0]][symbol]
        state_box[0] = nxt
        return out

    return BlackBoxProtocolOracle(
        name=name,
        alphabet=alpha,
        reset_fn=_reset,
        step_fn=_step,
    )


@dataclass
class MealyFSM:
    """Deterministic complete Mealy finite-state machine."""

    states: Tuple[str, ...]
    initial_state: str
    alphabet: Tuple[str, ...]
    transitions: Dict[str, Dict[str, Tuple[str, str]]]
    learning_stats: Dict[str, Any] = field(default_factory=dict)
    w_method_report: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.initial_state not in self.states:
            raise ValueError(f"Initial state {self.initial_state!r} not in states")
        for st in self.states:
            edges = self.transitions.get(st, {})
            for sym in self.alphabet:
                if sym not in edges:
                    raise ValueError(f"Incomplete transition ({st!r}, {sym!r})")

    def step_from(self, state: str, symbol: str) -> Tuple[str, str]:
        """Return ``(next_state, output)`` for ``(state, symbol)``."""
        if state not in self.transitions:
            raise KeyError(f"Unknown state {state!r}")
        if symbol not in self.transitions[state]:
            raise ValueError(f"Unknown symbol {symbol!r}")
        return self.transitions[state][symbol]

    def state_after(self, sequence: Iterable[str]) -> str:
        """Simulate input sequence from ``initial_state`` and return final state."""
        cur = self.initial_state
        for sym in sequence:
            cur, _ = self.step_from(cur, sym)
        return cur

    def run(self, sequence: Iterable[str]) -> Tuple[str, ...]:
        """Execute input sequence from ``initial_state`` and return output tuple."""
        cur = self.initial_state
        outputs: List[str] = []
        for sym in sequence:
            cur, out = self.step_from(cur, sym)
            outputs.append(out)
        return tuple(outputs)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize learned Mealy FSM into JSON-safe canonical structure."""
        return {
            "states": list(self.states),
            "initial_state": self.initial_state,
            "alphabet": list(self.alphabet),
            "transitions": {
                st: {sym: [nxt, out] for sym, (nxt, out) in self.transitions[st].items()}
                for st in self.states
            },
        }

    def to_graphviz_dot(self, graph_name: str = "LearnedMealyFSM") -> str:
        """Render the learned Mealy FSM as a Graphviz DOT digraph string."""
        def _esc(val: str) -> str:
            return val.replace("\\", "\\\\").replace('"', '\\"')

        lines = [
            f'digraph "{_esc(graph_name)}" {{',
            "    rankdir=LR;",
            f'    __start [shape=point, label=""];',
            f'    __start -> "{_esc(self.initial_state)}";',
        ]
        for st in self.states:
            lines.append(f'    "{_esc(st)}" [shape=circle];')
        for st in self.states:
            for sym in self.alphabet:
                nxt, out = self.transitions[st][sym]
                lines.append(f'    "{_esc(st)}" -> "{_esc(nxt)}" [label="{_esc(sym)} / {_esc(out)}"];')
        lines.append("}")
        return "\n".join(lines) + "\n"


class _OracleQuerier:
    """Memoized membership wrapper interacting ONLY via oracle.reset() & oracle.step()."""

    def __init__(self, oracle: Any, alphabet: Tuple[str, ...]) -> None:
        self._oracle = oracle
        self.alphabet = alphabet
        self._last_out_cache: Dict[Tuple[str, ...], str] = {}
        self.membership_queries = 0
        self.oracle_resets = 0
        self.oracle_steps = 0

    def query_trace(self, seq: Tuple[str, ...]) -> Tuple[str, ...]:
        if not seq:
            return ()
        all_cached = True
        for i in range(1, len(seq) + 1):
            if seq[:i] not in self._last_out_cache:
                all_cached = False
                break
        if all_cached:
            return tuple(self._last_out_cache[seq[:i]] for i in range(1, len(seq) + 1))

        self._oracle.reset()
        self.oracle_resets += 1
        self.membership_queries += 1
        outputs: List[str] = []
        for idx, sym in enumerate(seq, start=1):
            out = self._oracle.step(sym)
            self.oracle_steps += 1
            self._last_out_cache[seq[:idx]] = out
            outputs.append(out)
        return tuple(outputs)

    def query_last(self, seq: Tuple[str, ...]) -> str:
        if not seq:
            raise ValueError("Mealy membership query sequence must be non-empty")
        cached = self._last_out_cache.get(seq)
        if cached is not None:
            return cached
        return self.query_trace(seq)[-1]


class ObservationTable:
    """Shahbaz-Groz / Angluin Mealy Observation Table ``(S, E, T)``."""

    def __init__(self, alphabet: Tuple[str, ...], querier: _OracleQuerier) -> None:
        self.alphabet = alphabet
        self._querier = querier
        self.S: List[Tuple[str, ...]] = [()]
        self._S_set = {()}
        self.E: List[Tuple[str, ...]] = [(a,) for a in alphabet]
        self._E_set = set(self.E)
        self._cells: Dict[Tuple[Tuple[str, ...], Tuple[str, ...]], str] = {}
        self._fill()

    def _cell(self, prefix: Tuple[str, ...], suffix: Tuple[str, ...]) -> str:
        key = (prefix, suffix)
        val = self._cells.get(key)
        if val is None:
            val = self._querier.query_last(prefix + suffix)
            self._cells[key] = val
        return val

    def _s_extensions(self) -> List[Tuple[str, ...]]:
        exts: List[Tuple[str, ...]] = []
        for s in self.S:
            for a in self.alphabet:
                cand = s + (a,)
                if cand not in self._S_set:
                    exts.append(cand)
        return exts

    def _fill(self) -> None:
        rows = self.S + self._s_extensions()
        for r in rows:
            for e in self.E:
                self._cell(r, e)

    def row(self, prefix: Tuple[str, ...]) -> Tuple[str, ...]:
        return tuple(self._cell(prefix, e) for e in self.E)

    def find_unclosed_row(self) -> Optional[Tuple[str, ...]]:
        s_rows = {self.row(s) for s in self.S}
        for ext in self._s_extensions():
            if self.row(ext) not in s_rows:
                return ext
        return None

    def is_closed(self) -> bool:
        return self.find_unclosed_row() is None

    def find_inconsistency(self) -> Optional[Tuple[Tuple[str, ...], Tuple[str, ...], str, Tuple[str, ...]]]:
        by_row: Dict[Tuple[str, ...], List[Tuple[str, ...]]] = {}
        for s in self.S:
            by_row.setdefault(self.row(s), []).append(s)

        for group in by_row.values():
            if len(group) < 2:
                continue
            base = group[0]
            for other in group[1:]:
                for a in self.alphabet:
                    ext_a = base + (a,)
                    ext_b = other + (a,)
                    for e in self.E:
                        if self._cell(ext_a, e) != self._cell(ext_b, e):
                            return (base, other, a, e)
        return None

    def is_consistent(self) -> bool:
        return self.find_inconsistency() is None

    def add_state_prefix(self, seq: Tuple[str, ...]) -> None:
        for i in range(len(seq) + 1):
            pref = seq[:i]
            if pref not in self._S_set:
                self.S.append(pref)
                self._S_set.add(pref)
        self._fill()

    def add_suffix_with_closure(self, suffix: Tuple[str, ...]) -> None:
        if not suffix:
            return
        for i in range(len(suffix) - 1, -1, -1):
            sub = suffix[i:]
            if sub not in self._E_set:
                self.E.append(sub)
                self._E_set.add(sub)
        self._fill()

    def make_closed_and_consistent(self) -> None:
        while True:
            unclosed = self.find_unclosed_row()
            if unclosed is not None:
                self.add_state_prefix(unclosed)
                continue
            inconsistency = self.find_inconsistency()
            if inconsistency is not None:
                _, _, a, e = inconsistency
                self.add_suffix_with_closure((a,) + e)
                continue
            break

    def build_hypothesis(self) -> MealyFSM:
        if not self.is_closed():
            raise RuntimeError("Cannot build hypothesis from unclosed ObservationTable")
        if not self.is_consistent():
            raise RuntimeError("Cannot build hypothesis from inconsistent ObservationTable")

        row_to_idx: Dict[Tuple[str, ...], int] = {}
        reps: List[Tuple[str, ...]] = []
        for s in self.S:
            r = self.row(s)
            if r not in row_to_idx:
                row_to_idx[r] = len(reps)
                reps.append(s)

        states = tuple(f"S{i}" for i in range(len(reps)))
        transitions: Dict[str, Dict[str, Tuple[str, str]]] = {}
        for idx, rep in enumerate(reps):
            st_name = states[idx]
            edges: Dict[str, Tuple[str, str]] = {}
            for a in self.alphabet:
                out = self._cell(rep, (a,))
                nxt_idx = row_to_idx[self.row(rep + (a,))]
                edges[a] = (states[nxt_idx], out)
            transitions[st_name] = edges

        return MealyFSM(
            states=states,
            initial_state=states[0],
            alphabet=self.alphabet,
            transitions=transitions,
        )


def compute_state_cover(fsm: MealyFSM) -> Tuple[Tuple[str, ...], ...]:
    """Compute prefix-closed minimal state cover ``P`` via BFS from ``initial_state``."""
    visited = {fsm.initial_state: ()}
    queue: deque[str] = deque([fsm.initial_state])
    cover: List[Tuple[str, ...]] = [()]
    while queue:
        st = queue.popleft()
        path = visited[st]
        for sym in fsm.alphabet:
            nxt, _ = fsm.step_from(st, sym)
            if nxt not in visited:
                nxt_path = path + (sym,)
                visited[nxt] = nxt_path
                cover.append(nxt_path)
                queue.append(nxt)
    return tuple(cover)


def compute_characterization_set(fsm: MealyFSM) -> Tuple[Tuple[str, ...], ...]:
    """Compute Chow characterization set ``W`` via Moore partition refinement."""
    if len(fsm.states) <= 1:
        return tuple((sym,) for sym in fsm.alphabet)

    witnesses: List[Tuple[str, ...]] = []
    witness_set = set()

    def _add_witness(w: Tuple[str, ...]) -> None:
        if w not in witness_set:
            witness_set.add(w)
            witnesses.append(w)

    sig1: Dict[str, Tuple[str, ...]] = {
        st: tuple(fsm.step_from(st, sym)[1] for sym in fsm.alphabet)
        for st in fsm.states
    }
    block_map: Dict[Tuple[str, ...], List[str]] = {}
    for st in fsm.states:
        block_map.setdefault(sig1[st], []).append(st)

    rep_states = [grp[0] for grp in block_map.values()]
    for i in range(len(rep_states)):
        for j in range(i + 1, len(rep_states)):
            s1, s2 = rep_states[i], rep_states[j]
            for sym in fsm.alphabet:
                if fsm.step_from(s1, sym)[1] != fsm.step_from(s2, sym)[1]:
                    _add_witness((sym,))
                    break

    state_to_block: Dict[str, int] = {}
    blocks = list(block_map.values())
    for b_idx, grp in enumerate(blocks):
        for st in grp:
            state_to_block[st] = b_idx

    changed = True
    while changed:
        changed = False
        new_blocks: List[List[str]] = []
        for grp in blocks:
            if len(grp) <= 1:
                new_blocks.append(grp)
                continue
            sub_map: Dict[Tuple[int, ...], List[str]] = {}
            for st in grp:
                sig = tuple(state_to_block[fsm.step_from(st, sym)[0]] for sym in fsm.alphabet)
                sub_map.setdefault(sig, []).append(st)
            if len(sub_map) > 1:
                changed = True
                sub_groups = list(sub_map.values())
                for i in range(len(sub_groups)):
                    for j in range(i + 1, len(sub_groups)):
                        a_st = sub_groups[i][0]
                        b_st = sub_groups[j][0]
                        for sym in fsm.alphabet:
                            na, _ = fsm.step_from(a_st, sym)
                            nb, _ = fsm.step_from(b_st, sym)
                            if state_to_block[na] != state_to_block[nb]:
                                found_w: Optional[Tuple[str, ...]] = None
                                for w in witnesses:
                                    ca, cb = na, nb
                                    diff = False
                                    for ws in w:
                                        ca, oa = fsm.step_from(ca, ws)
                                        cb, ob = fsm.step_from(cb, ws)
                                        if oa != ob:
                                            diff = True
                                            break
                                    if diff:
                                        found_w = w
                                        break
                                if found_w is not None:
                                    _add_witness((sym,) + found_w)
                                break
                new_blocks.extend(sub_groups)
            else:
                new_blocks.append(grp)
        blocks = new_blocks
        state_to_block = {}
        for b_idx, grp in enumerate(blocks):
            for st in grp:
                state_to_block[st] = b_idx

    if not witnesses:
        return tuple((sym,) for sym in fsm.alphabet)
    return tuple(witnesses)


def _generate_bounded_words(alphabet: Tuple[str, ...], max_len: int) -> List[Tuple[str, ...]]:
    words: List[Tuple[str, ...]] = [()]
    frontier: List[Tuple[str, ...]] = [()]
    for _ in range(max_len):
        next_frontier: List[Tuple[str, ...]] = []
        for pref in frontier:
            for sym in alphabet:
                w = pref + (sym,)
                words.append(w)
                next_frontier.append(w)
        frontier = next_frontier
    return words


def w_method_equivalence_check(
    fsm: MealyFSM,
    oracle: Any,
    extra_depth: int = 2,
    _querier: Optional[_OracleQuerier] = None,
) -> Dict[str, Any]:
    """Execute Chow's W-Method equivalence check ``P . I^(<= extra_depth + 1) . W``."""
    if extra_depth < 0:
        raise ValueError(f"extra_depth must be >= 0, got {extra_depth}")

    querier = _querier if _querier is not None else _OracleQuerier(oracle, fsm.alphabet)
    state_cover = compute_state_cover(fsm)
    w_set = compute_characterization_set(fsm)
    mid_words = _generate_bounded_words(fsm.alphabet, extra_depth + 1)

    seen_sequences = set()
    total_sequences = 0
    matched_sequences = 0

    for p in state_cover:
        for mid in mid_words:
            pm = p + mid
            for w in w_set:
                seq = pm + w
                if seq in seen_sequences:
                    continue
                seen_sequences.add(seq)
                total_sequences += 1

                hyp_out = fsm.run(seq)
                ora_out = querier.query_trace(seq)
                if hyp_out != ora_out:
                    fail_idx = 0
                    for idx, (ho, oo) in enumerate(zip(hyp_out, ora_out)):
                        if ho != oo:
                            fail_idx = idx
                            break
                    ce = seq[: fail_idx + 1]
                    return {
                        "equivalent": False,
                        "counterexample": ce,
                        "total_sequences": total_sequences,
                        "matched_sequences": matched_sequences,
                        "conformance_pct": round((matched_sequences / total_sequences) * 100.0, 4),
                        "state_cover_size": len(state_cover),
                        "w_set_size": len(w_set),
                        "w_set": [list(w_seq) for w_seq in w_set],
                    }
                matched_sequences += 1

    return {
        "equivalent": True,
        "counterexample": None,
        "total_sequences": total_sequences,
        "matched_sequences": matched_sequences,
        "conformance_pct": 100.0 if total_sequences > 0 else 0.0,
        "state_cover_size": len(state_cover),
        "w_set_size": len(w_set),
        "w_set": [list(w_seq) for w_seq in w_set],
    }


def _extract_distinguishing_suffix_rivest_schapire(
    hypothesis: MealyFSM,
    table: ObservationTable,
    querier: _OracleQuerier,
    counterexample: Tuple[str, ...],
) -> Tuple[str, ...]:
    m = len(counterexample)
    if m < 2:
        return counterexample

    state_to_rep: Dict[str, Tuple[str, ...]] = {}
    seen_rows = set()
    idx_counter = 0
    for s in table.S:
        r = table.row(s)
        if r not in seen_rows:
            seen_rows.add(r)
            state_to_rep[f"S{idx_counter}"] = s
            idx_counter += 1

    def _pred_at(k: int) -> str:
        u_k = state_to_rep[hypothesis.state_after(counterexample[:k])]
        v_k = counterexample[k:]
        return querier.query_last(u_k + v_k)

    lo = 0
    hi = m - 1
    base_val = _pred_at(lo)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if _pred_at(mid) == base_val:
            lo = mid
        else:
            hi = mid
    return counterexample[lo + 1 :]


def learn_mealy_lstar(
    oracle: Any,
    extra_depth: int = 2,
    alphabet: Optional[Sequence[str]] = None,
    max_rounds: int = 128,
) -> MealyFSM:
    """Learn a minimal deterministic Mealy FSM strictly via ``oracle.reset()`` / ``oracle.step()``."""
    raw_alpha = alphabet if alphabet is not None else oracle.alphabet
    alpha = tuple(dict.fromkeys(str(sym) for sym in raw_alpha))
    if not alpha:
        raise ValueError("Alphabet must be non-empty")

    querier = _OracleQuerier(oracle, alpha)
    table = ObservationTable(alpha, querier)

    rounds = 0
    hypothesis: Optional[MealyFSM] = None
    eq_report: Dict[str, Any] = {}

    for _ in range(max_rounds):
        rounds += 1
        table.make_closed_and_consistent()
        hypothesis = table.build_hypothesis()
        eq_report = w_method_equivalence_check(
            hypothesis,
            oracle,
            extra_depth=extra_depth,
            _querier=querier,
        )
        if eq_report["equivalent"]:
            break
        ce = eq_report["counterexample"]
        if not ce:
            raise RuntimeError("W-method reported non-equivalence without counterexample")
        suffix = _extract_distinguishing_suffix_rivest_schapire(hypothesis, table, querier, ce)
        table.add_suffix_with_closure(suffix)
    else:
        raise RuntimeError(f"Mealy L* failed to converge within {max_rounds} rounds")

    assert hypothesis is not None
    hypothesis.w_method_report = eq_report
    hypothesis.learning_stats = {
        "rounds": rounds,
        "states_learned": len(hypothesis.states),
        "table_S_size": len(table.S),
        "table_E_size": len(table.E),
        "table_closed": table.is_closed(),
        "table_consistent": table.is_consistent(),
        "membership_queries": querier.membership_queries,
        "oracle_resets": querier.oracle_resets,
        "oracle_steps": querier.oracle_steps,
    }
    return hypothesis


def synthesize_cleanroom_python(learned_fsm: MealyFSM, class_name: str) -> str:
    """Emit standalone, import-free clean-room Python 3 class source code for ``learned_fsm``."""
    if not class_name.isidentifier() or keyword.iskeyword(class_name):
        raise ValueError(f"Invalid Python class identifier: {class_name!r}")

    lines: List[str] = [
        f"class {class_name}:",
        '    """Standalone clean-room Mealy FSM synthesized by black-box L* + W-method."""',
        "",
        f"    ALPHABET = {learned_fsm.alphabet!r}",
        f"    STATES = {learned_fsm.states!r}",
        f"    INITIAL_STATE = {learned_fsm.initial_state!r}",
        "    TRANSITIONS = {",
    ]
    for st in learned_fsm.states:
        lines.append(f"        {st!r}: {{")
        for sym in learned_fsm.alphabet:
            nxt, out = learned_fsm.transitions[st][sym]
            lines.append(f"            {sym!r}: ({nxt!r}, {out!r}),")
        lines.append("        },")
    lines.extend(
        [
            "    }",
            "",
            "    def __init__(self) -> None:",
            "        self.state = self.INITIAL_STATE",
            "",
            "    def reset(self) -> None:",
            "        self.state = self.INITIAL_STATE",
            "",
            "    def step(self, symbol: str) -> str:",
            "        edges = self.TRANSITIONS.get(self.state)",
            "        if edges is None or symbol not in edges:",
            "            raise ValueError(f'Unsupported symbol {symbol!r} in state {self.state!r}')",
            "        next_state, output = edges[symbol]",
            "        self.state = next_state",
            "        return output",
            "",
            "    def run(self, sequence):",
            "        self.reset()",
            "        return tuple(self.step(sym) for sym in sequence)",
            "",
        ]
    )
    return "\n".join(lines)


def compile_cleanroom_class(source_code: str, class_name: str) -> type:
    """Compile synthesized clean-room Python source into a live class object."""
    if not class_name.isidentifier() or keyword.iskeyword(class_name):
        raise ValueError(f"Invalid Python class identifier: {class_name!r}")
    code_obj = compile(source_code, f"<cleanroom:{class_name}>", "exec")
    namespace: Dict[str, Any] = {}
    exec(code_obj, namespace, namespace)  # noqa: S102
    cls = namespace.get(class_name)
    if not isinstance(cls, type):
        raise RuntimeError(f"Synthesized code did not define class {class_name!r}")
    return cls


def generate_adversarial_sequences(
    protocol_name: str,
    alphabet: Sequence[str],
    count: int = 2200,
    seed: Optional[int] = None,
) -> List[Tuple[str, ...]]:
    """Generate deterministic edge-case + fuzz adversarial sequences over ``alphabet``."""
    alpha = tuple(alphabet)
    if seed is None:
        seed = int.from_bytes(hashlib.sha256(protocol_name.encode("utf-8")).digest()[:8], "big")
    rng = random.Random(seed)

    sequences: List[Tuple[str, ...]] = []
    seen = set()

    def _add(seq: Tuple[str, ...]) -> None:
        if len(sequences) < count and seq not in seen:
            seen.add(seq)
            sequences.append(seq)

    _add(())
    for a in alpha:
        _add((a,))
    for a in alpha:
        for b in alpha:
            _add((a, b))
    for a in alpha:
        for rep in (3, 5, 8, 12):
            _add((a,) * rep)
    for a in alpha:
        for b in alpha:
            if a != b:
                _add((a, b) * 4)

    attempts = 0
    max_attempts = count * 10
    while len(sequences) < count and attempts < max_attempts:
        attempts += 1
        length = rng.randint(3, 24)
        _add(tuple(rng.choice(alpha) for _ in range(length)))

    while len(sequences) < count:
        length = rng.randint(18, 30)
        sequences.append(tuple(rng.choice(alpha) for _ in range(length)))

    return sequences


def differential_verify_cleanroom(
    oracle: Any,
    cleanroom_cls: type,
    protocol_name: str,
    num_sequences: int = 2200,
) -> Dict[str, Any]:
    """Differentially test ``cleanroom_cls()`` against ``oracle`` over ``num_sequences`` traces."""
    sequences = generate_adversarial_sequences(
        protocol_name=protocol_name,
        alphabet=oracle.alphabet,
        count=num_sequences,
    )
    cleanroom = cleanroom_cls()

    matched = 0
    mismatches = 0
    first_mismatch: Optional[Dict[str, Any]] = None

    for seq in sequences:
        oracle.reset()
        cleanroom.reset()
        seq_ok = True
        for step_idx, sym in enumerate(seq):
            ora_out = oracle.step(sym)
            cr_out = cleanroom.step(sym)
            if ora_out != cr_out:
                seq_ok = False
                if first_mismatch is None:
                    first_mismatch = {
                        "sequence": list(seq),
                        "step_index": step_idx,
                        "symbol": sym,
                        "oracle_output": ora_out,
                        "cleanroom_output": cr_out,
                    }
                break
        if seq_ok:
            matched += 1
        else:
            mismatches += 1

    total = len(sequences)
    return {
        "adversarial_sequences": total,
        "adversarial_matches": matched,
        "adversarial_mismatches": mismatches,
        "adversarial_match_pct": round((matched / total) * 100.0, 4) if total else 0.0,
        "first_mismatch": first_mismatch,
    }
