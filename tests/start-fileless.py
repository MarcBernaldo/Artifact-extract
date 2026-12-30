"""Starts two harmless processes that look like fileless malware, for the tests on a real host.

    python3 tests/start-fileless.py        # Linux only; both end by themselves in 10 minutes

One runs a copy of sleep that is then deleted, the other a copy that only exists in memory
(memfd). Prints their PIDs: a collection has to bring both programs back.
"""
import os
import shutil
import subprocess
import tempfile

sleep = os.path.realpath(shutil.which("sleep"))
folder = tempfile.mkdtemp()
copy = os.path.join(folder, "gone")
shutil.copy(sleep, copy)
quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "start_new_session": True}
# Where sleep is one of many names of a single program, it looks at how it was called.
gone = subprocess.Popen(["sleep", "600"], executable=copy, **quiet)
shutil.rmtree(folder)

fd = os.memfd_create("artifact-extract-test")
with open(sleep, "rb") as source:
    os.write(fd, source.read())
memory = subprocess.Popen(["sleep", "600"], executable=f"/proc/{os.getpid()}/fd/{fd}", pass_fds=[fd], **quiet)
print(gone.pid, memory.pid)
