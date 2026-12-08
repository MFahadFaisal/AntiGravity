"""
Fair, Isolated Scenario Manager for E3 v3.
Runs TWO physically independent local CloakingLabServer instances on 127.0.0.1
(one exclusively for Chrome MV3, one exclusively for the HTTP Crawler),
randomizes/counterbalances execution order across repeated trials, and resets
ephemeral state independently per condition so neither collector ever consumes
the other's first visit.
"""

from __future__ import annotations

import random
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from research.cloaking_lab import CloakingLabServer, LabScenario


@dataclass
class TrialPair:
    trial_num: int
    scenario: LabScenario
    order: Tuple[str, str]   # ("chrome", "crawler") or ("crawler", "chrome")


class IsolatedScenarioManager:
    """Manages two independent CloakingLabServer instances and counterbalanced trial schedules."""

    def __init__(self, seed: int = 42):
        self.seed = seed
        self.chrome_lab = CloakingLabServer(host="127.0.0.1", port=0)
        self.crawler_lab = CloakingLabServer(host="127.0.0.1", port=0)
        self.chrome_base_url = ""
        self.crawler_base_url = ""

    def start(self) -> Tuple[str, str]:
        self.chrome_base_url = self.chrome_lab.start()
        self.crawler_base_url = self.crawler_lab.start()
        return self.chrome_base_url, self.crawler_base_url

    def stop(self) -> None:
        self.chrome_lab.stop()
        self.crawler_lab.stop()

    def __enter__(self) -> "IsolatedScenarioManager":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def reset_condition(self, condition: str) -> None:
        if condition == "chrome":
            self.chrome_lab.reset_ephemeral_state()
        elif condition == "crawler":
            self.crawler_lab.reset_ephemeral_state()
        else:
            self.chrome_lab.reset_ephemeral_state()
            self.crawler_lab.reset_ephemeral_state()

    def select_scenarios(self, mode: str = "stratified") -> List[LabScenario]:
        """
        mode='all'        : all 120 scenarios (84 benchmark + 36 holdout)
        mode='stratified' : balanced representative subset (48 scenarios:
                            6 clean, 6 benign_login, 6 uncloaked, 30 cloaked [5 per mechanism],
                            drawn from BOTH benchmark and unseen holdout splits!)
        """
        all_sc = self.chrome_lab.scenarios
        if mode == "all":
            return list(all_sc)

        selected: List[LabScenario] = []
        # Benchmark: 4 clean, 4 benign_login, 4 uncloaked, 3 per cloaking mechanism (18) = 30
        # Holdout:   2 clean, 2 benign_login, 2 uncloaked, 2 per cloaking mechanism (12) = 18
        # Total = 48 diverse scenarios spanning every category, mechanism, language & split!
        quotas = {
            ("benchmark", "clean", "none"): 4,
            ("benchmark", "benign_login", "none"): 4,
            ("benchmark", "uncloaked_phish", "none"): 4,
            ("holdout", "clean", "none"): 2,
            ("holdout", "benign_login", "none"): 2,
            ("holdout", "uncloaked_phish", "none"): 2,
        }
        for ctype in ("ua_cloak", "referer_cloak", "js_cloak", "header_cloak", "ephemeral_cloak", "multi_cloak"):
            quotas[("benchmark", "cloaked_phish", ctype)] = 3
            quotas[("holdout", "cloaked_phish", ctype)] = 2

        counts: Dict[Tuple[str, str, str], int] = {}
        for sc in all_sc:
            key = (sc.split, sc.category, sc.cloaking_type)
            limit = quotas.get(key, 0)
            if counts.get(key, 0) < limit:
                selected.append(sc)
                counts[key] = counts.get(key, 0) + 1
        return selected

    def build_counterbalanced_schedule(self, scenarios: List[LabScenario], trials: int = 2) -> List[TrialPair]:
        """Builds a reproducible randomized counterbalanced schedule across independent trials."""
        rng = random.Random(self.seed)
        schedule: List[TrialPair] = []
        for t in range(1, trials + 1):
            shuffled = list(scenarios)
            rng.shuffle(shuffled)
            for idx, sc in enumerate(shuffled):
                # Counterbalance order across scenarios and flip between trials
                chrome_first = ((idx + t) % 2 == 0)
                order = ("chrome", "crawler") if chrome_first else ("crawler", "chrome")
                schedule.append(TrialPair(trial_num=t, scenario=sc, order=order))
        return schedule
