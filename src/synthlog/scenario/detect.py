"""Detection alerts (SPEC 4.4.2, `detect`): EDR/XDR alerts raised by an activity.

`detect: {vision_one: "<model>"}` on a `host.process` makes the host's `vision_one` agent write
one alert, in addition to what the router has the other agents record (Sysmon 1). The alert is
rendered from the same activity occurrence, so host, user, image, command line, parent command
line and hash are the same values in both lines. One alert is written per activity, at the time
of its first occurrence, whatever `count` says.

Alerts are not routed by `router.py`'s `observes`; this module turns each `detect` entry into an
`Observation` that `Backfill` renders. Entries it cannot honour (unknown product, host without
the agent, unusable profile) give a warning and no alert; a model that is not in the profile's
pool is an error, since the engine would write a null model.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from synthlog.profiles.loader import LoadedProfile
from synthlog.scenario.activity import HostProcess
from synthlog.scenario.router import Observation, RouteError, Router


@dataclass(frozen=True)
class DetectProduct:
    agent: str  # environment `hosts[].agents` entry that reports the alert
    profile_id: str
    pool: str  # pool of the profile holding the detection models
    attr: str  # attribute of a pool entry that is the model name


DETECT_PRODUCTS: dict[str, DetectProduct] = {
    "vision_one": DetectProduct("vision_one", "trendmicro.vision_one.alert", "models", "model"),
}


@dataclass
class DetectResult:
    alerts: list[Observation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def model_entries(profile: LoadedProfile, product: DetectProduct, model: object) -> list:
    """The pool entries of `profile` for detection model `model`."""
    return [
        item
        for item in profile.profile.pools.get(product.pool, [])
        if str((item.model_extra or {}).get(product.attr)) == str(model)
    ]


def detect_alerts(
    router: Router,
    activity: object,
    profiles: Mapping[str, LoadedProfile],
    path: str,
) -> DetectResult:
    """The alerts `activity.detect` asks for. Raises RouteError for a model not in the pool."""
    result = DetectResult()
    detect = getattr(activity, "detect", None)
    if not detect:
        return result
    if not isinstance(activity, HostProcess):
        result.warnings.append(
            f"{path}.detect: detect is only supported on host.process, not on "
            f"{getattr(activity, 'type', 'this activity')}; ignored"
        )
        return result
    host = router.host(activity.host, f"{path}.host")
    for name, model in detect.items():
        where = f"{path}.detect.{name}"
        product = DETECT_PRODUCTS.get(name)
        if product is None:
            known = ", ".join(sorted(DETECT_PRODUCTS))
            result.warnings.append(
                f"{where}: unknown detection product '{name}' (known: {known}); detect ignored"
            )
            continue
        if product.agent not in host.agents:
            result.warnings.append(
                f"{where}: host {host.name} has no '{product.agent}' agent; detect ignored, "
                "no alert is written"
            )
            continue
        loaded = profiles.get(product.profile_id)
        if loaded is None:
            result.warnings.append(
                f"{where}: profile {product.profile_id} is not available (missing, not "
                "approved, or changed after approval); detect ignored, no alert is written"
            )
            continue
        if not model_entries(loaded, product, model):
            raise RouteError(
                f"detection model '{model}' is not in pool '{product.pool}' of profile "
                f"{product.profile_id}; add an entry to a workspace override of the profile "
                "(an invented one needs synthetic: true, verified: false, source: synthetic)",
                where,
            )
        profile = loaded.profile
        result.alerts.append(
            Observation(
                profile_id=profile.id,
                event_type=profile.event_types[0].name,
                outcome=None,
                host=host.name,
                agent=product.agent,
            )
        )
    return result
