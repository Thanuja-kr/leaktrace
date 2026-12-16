"""Isolated browser and backend checks. Use lab/offline on PYTHONPATH."""
import os,sys,time,tempfile,threading,runpy
from pathlib import Path
import uvicorn
root=Path.cwd()
sys.path.insert(0,str(root))
assert 'sitecustomize' in sys.modules and os.environ['LEAKTRACE_TEST_GUARD']
base=Path(tempfile.mkdtemp(prefix='LeakTrace-'))
os.environ.update(LEAKTRACE_RUNTIME_DIR=str(base/'runtime'),LEAKTRACE_DB_PATH=str(base/'runtime/store.db'),LEAKTRACE_DATA_DIR=str(base/'data'),LEAKTRACE_RESULTS_DIR=str(base/'results'),LEAKTRACE_LEDGER_NODE_URLS='',LEAKTRACE_TEST_URL='http://127.0.0.1:18762')
print('Temporary runtime',base)
server=uvicorn.Server(uvicorn.Config('src.services.main:app',host='127.0.0.1',port=18762,log_level='error'))
thread=threading.Thread(target=server.run)
thread.start()
try:
    while not server.started:
        if not thread.is_alive(): raise RuntimeError('Isolated API failed')
        time.sleep(.2)
    runpy.run_path('lab/check_v2_ui.py')
finally:
    server.should_exit=True
    thread.join()
