import os
import sys
import time
import socket
import signal
import traceback
from contextlib import contextmanager

def stop_child(pid : int, timeout : float = 10.0) -> int:
    """ Send SIGTERM to `pid`, wait up to `timeout` seconds for it to
        exit, then SIGKILL it.  Returns its wait status.
    """
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done == pid:
                return status
            time.sleep(0.01)
        os.kill(pid, signal.SIGKILL)
        return os.waitpid(pid, 0)[1]
    except ChildProcessError: # already reaped
        return 0

@contextmanager
def child_process(fn, *args, **kws):
    """ Run fn(*args, **kws) in a forked child process,
        and yield the child's pid.

        After the context completes, the child is sent a SIGTERM
        and reaped (SIGKILL after 10 s).  The child always exits
        when fn returns or raises: it never runs the parent's code.
    """
    child_pid = os.fork()
    if child_pid == 0:
        code = 0
        try:
            fn(*args, **kws)
        except BaseException:
            traceback.print_exc()
            code = 1
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(code)
    try:
        yield child_pid
    finally:
        stop_child(child_pid)

@contextmanager
def child_server(server, *args, **kws):
    """ Create a UNIX socket and run the server
        in a child process.

        After context completes, the server is
        sent a SIGTERM.

        >>> def echo(sock):
        >>>     while True:
        >>>         msg = sock.recv(1024)
        >>>         sock.sendall(msg)
        >>> def run():
        >>>     with child_server(echo) as sock:
        >>>         sock.sendall(b"Hello")
        >>>         print( sock.recv(1024) )
    """
    c, s = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    def serve():
        c.close()
        server(s, *args, **kws)
        assert False, "Server returned!"

    with child_process(serve):
       s.close()
       yield c
