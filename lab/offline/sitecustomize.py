"""Process-scoped loopback-only test guard, opt in via PYTHONPATH."""
import os
import sys
from pathlib import Path

if os.getenv('LEAKTRACE_TEST_GUARD'):
    log=Path(os.environ['LEAKTRACE_TEST_GUARD'])
    def record(text):
        with log.open('a',encoding='utf8') as out:
            out.write(str(os.getpid())+' '+text+'\n')
    def guard(event,args):
        if event in ('socket.getaddrinfo','socket.gethostbyname','socket.gethostbyaddr'):
            host=args[0]
        elif event in ('socket.connect','socket.sendto'):
            address=args[1]
            if not isinstance(address,tuple):
                return
            host=address[0]
        else:
            return
        if host not in ('127.0.0.1','::1','localhost',None):
            record('BLOCKED '+event+' '+str(host))
            raise PermissionError('External networking disabled for offline validation')
    sys.addaudithook(guard)
    record('GUARD')
