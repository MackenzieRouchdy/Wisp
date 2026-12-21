"""Own only this suite's wisp processes and their named resources."""
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time


def remove_storage(path):
    # A stopped run may contain overlay work/work or payload directories at 000.
    if path.is_symlink():
        raise RuntimeError(f'refusing symlink in place of run directory: {path}')
    def repair(directory):
        directory.chmod(0o700)
        for entry in directory.iterdir():
            if not entry.is_symlink() and entry.is_dir():
                repair(entry)
    repair(path)
    shutil.rmtree(path)


class Suite:
    def __init__(self, parent):
        self.parent = parent
        self.processes = []
        self.names_before = set(parent.iterdir())
        self.storage_before = set(Path('/tmp').glob('wisp-[0-9]*'))

    def owned(self, path):
        match = re.fullmatch(r'wisp-(\d+)-(\d+)', path.name)
        return match and int(match[1]) in {p.pid for p in self.processes}

    def groups(self):
        return [p for p in self.parent.iterdir() if p not in self.names_before and self.owned(p)]

    def storage(self):
        return [p for p in Path('/tmp').glob('wisp-[0-9]*') if p not in self.storage_before and self.owned(p)]

    def start(self, args, **kwargs):
        process = subprocess.Popen(args, **kwargs)
        self.processes.append(process)
        return process

    def execute(self, args, *, input=None, capture_output=False, timeout=8, **kwargs):
        if capture_output:
            kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if input is not None:
            kwargs['stdin'] = subprocess.PIPE
        process = self.start(args, **kwargs)
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except BaseException:
            if process.poll() is None:
                process.kill()
            self.recover()
            process.communicate(timeout=3)
            raise
        return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)

    def wait_empty(self, groups):
        deadline = time.monotonic() + 3
        def populated(group):
            try:
                return 'populated 1' in (group / 'cgroup.events').read_text()
            except FileNotFoundError:
                return False
        while any(populated(group) for group in groups):
            if time.monotonic() >= deadline:
                raise RuntimeError('owned sandbox cgroup still populated')
            time.sleep(0.01)

    def recover(self):
        # Catchable failures in the test runner also have an external cleanup
        # path. Never sweep unrelated wisp runs or change host controllers.
        for process in self.processes:
            if process.poll() is None:
                process.kill()
        groups = self.groups()
        for group in groups:
            try:
                (group / 'cgroup.kill').write_text('1')
            except FileNotFoundError:
                pass  # A normally exiting wisp may have removed it already.
        for process in self.processes:
            process.wait(timeout=3)
        self.wait_empty(groups)
        for group in groups:
            try:
                group.rmdir()
            except FileNotFoundError:
                pass
        for path in self.storage():
            if path.stat().st_uid != os.getuid():
                raise RuntimeError(f'refusing storage owned by another user: {path}')
            remove_storage(path)

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        leftovers = self.groups() or self.storage() or any(p.poll() is None for p in self.processes)
        self.recover()
        if kind is None and leftovers:
            raise AssertionError('suite recovered unexpected leaked resources')
        return False
