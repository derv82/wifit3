from enum import Enum, IntEnum, IntFlag, StrEnum, auto
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Optional

class ToolName(StrEnum):
    CPU_CRACK = "cpu_crack"
    SAE_CPU_CRACK = "sae_cpu_crack"
    HASHCAT = "hashcat"
    HASHTOPOLIS = "hashtopolis"

class HashMode(IntEnum):
    """hashcat's ``-m`` for a job's hashlines."""
    WPA = 22000
    SAE_HNP = 49800
    SAE_H2E = 51200

class ToolCapability(IntFlag):
    NONE = 0
    KILLABLE = auto()
    SINGLETON = auto()      # only one instance of this tool may run at a time
    ADOPTABLE = auto()      # the job outlives the app (its process, or a saved place); adopt it on relaunch

class JobAction(IntFlag):
    """What a job will accept right now; recomputed on every poll, never persisted."""
    NONE = 0
    STOP = auto()
    SKIP = auto()
    CLEAR = auto()
    PAUSE = auto()
    RESUME = auto()

class ToolStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    ERROR = "ERROR"
    STOPPED = "STOPPED"

@dataclass
class JobState:
    """Schema for jobs.json persistence."""
    job_id: str                 # tool name, capture file stem, submit time; also names the job's files
    tool_name: str
    capture_path: str           # the AP's capture the job was submitted for
    hashlines_path: str         # the .hc22000, .hc49800 or .hc51200 the tool cracks
    status: ToolStatus
    progress_msg: str           # e.g., "12% (ETA: 1h)" or error reason
    hash_mode: HashMode = HashMode.WPA          # of the hashlines
    display_name: str = "Unknown Job"           # Human-readable name (e.g. "Hashcat (ASUS)")
    percent: Optional[float] = None             # how far through the current work, once known
    detail: str = ""                            # what the work is on, e.g. "rockyou.txt (2/3)"
    key: Optional[str] = None                   # recovered PSK; None for tools that recover none
    auto_crack: bool = False                    # submitted by auto-crack on capture, not by the user
    # Tool-specific tracking data (only one of these usually populated)
    pid: Optional[int] = None
    log_path: Optional[str] = None
    api_id: Optional[str] = None
    config: dict[str, Any] = field(default_factory=dict)        # launch request from the tool's modal
    tool_state: dict[str, Any] = field(default_factory=dict)    # tool-owned; read through the tool's queue class
    actions: JobAction = JobAction.NONE                         # derived each poll, not persisted

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        del data["actions"]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "JobState":
        """Build a job from its persisted form, ignoring keys this version no longer has."""
        known = {f.name for f in fields(cls)}
        kwargs = {k: v for k, v in data.items() if k in known}
        if "automatic" in data:
            kwargs.setdefault("auto_crack", data["automatic"])
        kwargs.setdefault("hashlines_path", data["capture_path"])     # older jobs cracked the capture
        kwargs["status"] = ToolStatus(data["status"])
        kwargs["hash_mode"] = HashMode(data.get("hash_mode", HashMode.WPA))     # older jobs were all WPA
        for name in ("config", "tool_state"):
            if kwargs.get(name) is None:
                kwargs[name] = {}
        return cls(**kwargs)

@dataclass
class ToolResult:
    status: ToolStatus
    value: Optional[str] = None # The progress string or error msg
    percent: Optional[float] = None
    detail: str = ""
    keys: tuple[str, ...] = ()                  # every PSK recovered so far; empty for tools that recover none
    actions: JobAction = JobAction.NONE

    def __str__(self) -> str:
        return (f"status={self.status.value}, value={self.value}, percent={self.percent}, "
                f"detail={self.detail}, keys={self.keys}, actions={self.actions.name}")
