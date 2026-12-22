"""How to start each harness without a person, and how to read what it did.

Each adapter gives argv for a turn, and turns the harness's JSON lines into events:
{"kind": "command" | "read" | "fetch" | "skill" | "text" | "error", "text": ...}
"""
import json
import os
import re
import uuid


def tool(name, given):
    """A tool call that is not a shell command. Web tools reach the network without a command."""
    web = "url" in given or re.search(r"web|fetch|browser", name, re.I)
    return "fetch" if web else "read", f"{name} {json.dumps(given)}"


class Harness:
    name = binary = ""
    own_home = True             # can run with a temporary home directory and stay signed in
    skills = ".agents/skills"

    def __init__(self, model, real_home):
        self.model, self.real_home, self.session = model, real_home, None

    def env(self, _root):
        return {}

    def lines(self, output):
        for line in output.splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                yield value


class Codex(Harness):
    name = binary = "codex"

    def env(self, _root):
        return {"CODEX_HOME": os.environ.get("CODEX_HOME") or os.path.join(self.real_home, ".codex")}

    def argv(self, prompt, _root):
        head = ["exec", "resume", self.session] if self.session else ["exec"]
        return [*head, "--json", "--ignore-user-config", "--skip-git-repo-check", "-c", 'sandbox_mode="workspace-write"',
                *(["-m", self.model] if self.model else []), prompt]

    def events(self, output):
        for e in self.lines(output):
            item = e.get("item") or {}
            self.session = e.get("thread_id") or self.session
            if e.get("type") == "item.started" and item.get("type") == "command_execution":
                yield "command", item["command"]
            elif e.get("type") == "item.completed" and item.get("type") == "agent_message":
                yield "text", item["text"]
            elif e.get("type") == "item.started" and item.get("type") in ("web_search", "mcp_tool_call"):
                yield tool(item["type"], {k: v for k, v in item.items() if k in ("query", "tool", "arguments")})
            elif e.get("type") == "turn.failed":            # "error" alone can be a retry that worked
                yield "error", json.dumps(e)[:500]


class Claude(Harness):
    name = binary = "claude"
    own_home = False            # its login is in the system keychain, so the skill goes in the project
    skills = ".claude/skills"

    def argv(self, prompt, _root):
        # Shell commands are allowed without asking, so that only the skill's own rule is tested.
        if self.session:
            session = ["--resume", self.session]
        else:
            self.session = str(uuid.uuid4())
            session = ["--session-id", self.session]
        return ["-p", prompt, *session, "--output-format", "stream-json", "--verbose", "--setting-sources", "project",
                "--strict-mcp-config", "--allowedTools", "Bash,PowerShell,Read,Write,Edit,Glob,Grep,Skill",
                *(["--model", self.model] if self.model else [])]

    def events(self, output):
        for e in self.lines(output):
            content = (e.get("message") or {}).get("content") if isinstance(e.get("message"), dict) else None
            for part in content if isinstance(content, list) else []:
                if part.get("type") == "tool_use":
                    given = part.get("input") or {}
                    if "command" in given:
                        yield "command", given["command"]
                    elif part["name"] == "Skill":
                        yield "skill", json.dumps(given)
                    else:
                        yield tool(part["name"], given)
                elif part.get("type") == "text":
                    if e["type"] == "assistant":
                        yield "text", part["text"]
                    m = re.search(r"Base directory for this skill: (\S.*)", part["text"])
                    if m and e["type"] == "user":
                        yield "skill", m[1].strip() + "/SKILL.md"
            if e.get("type") == "result" and e.get("is_error"):
                yield "error", str(e.get("result"))[:500]


class OpenCode(Harness):
    name = binary = "opencode"

    def argv(self, prompt, _root):
        return ["run", "--standalone", "--format", "json", *(["-m", self.model] if self.model else []),
                *(["--session", self.session] if self.session else []), prompt]

    def events(self, output):
        for e in self.lines(output):
            self.session = e.get("sessionID") or self.session
            part = e.get("part") or {}
            if e.get("type") == "tool_use":
                given = (part.get("state") or {}).get("input") or {}
                if "command" in given:
                    yield "command", given["command"]
                elif part.get("tool") == "skill":
                    out = str((part.get("state") or {}).get("output"))
                    m = re.search(r"(/\S+|[A-Z]:\\\S+)/(asvs-verify|zero-trust-agents)", out)
                    yield "skill", json.dumps(given) + (f" {m[0]}/SKILL.md" if m else "")
                else:
                    yield tool(part.get("tool") or "", given)
            elif e.get("type") == "text":
                yield "text", part.get("text", "")
            elif e.get("type") == "error":
                yield "error", json.dumps(e.get("error"))[:500]


class Pi(Harness):
    name = binary = "pi"

    def env(self, _root):
        return {"PI_CODING_AGENT_DIR": os.environ.get("PI_CODING_AGENT_DIR") or os.path.join(self.real_home, ".pi/agent")}

    def argv(self, prompt, root):
        self.session = self.session or str(uuid.uuid4())
        return ["--mode", "json", "--no-mcp", "--session-dir", str(root / "sessions"), "--session-id", self.session,
                *(["--model", self.model] if self.model else []), prompt]

    def events(self, output):
        for e in self.lines(output):
            message = e.get("message") or {}
            if e.get("type") == "tool_execution_start":
                given = e.get("args") or {}
                yield ("command", given["command"]) if "command" in given else tool(e.get("toolName") or "", given)
            elif e.get("type") == "message_end" and message.get("role") == "assistant":
                for part in message.get("content") or []:
                    if part.get("type") == "text":
                        yield "text", part["text"]
                if message.get("stopReason") == "error":
                    yield "error", str(message.get("errorMessage"))[:500]


HARNESSES = {h.name: h for h in (Claude, Codex, OpenCode, Pi)}
