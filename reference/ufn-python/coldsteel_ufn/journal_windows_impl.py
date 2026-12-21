# SPDX-License-Identifier: Apache-2.0
"""Opt-in Windows transfer journal; restart whole objects, never promote partials."""
from contextlib import ExitStack, contextmanager
import json,os,re,sqlite3,threading,uuid
from pathlib import Path
from . import journal_windows as win

TOKEN=re.compile(r'^[0-9a-f]{32}$')
PREFIX='.coldsteel-journal-'
MAX_ATTEMPTS=1024

def token(value):
    if not isinstance(value,str) or not TOKEN.fullmatch(value):raise ValueError('Invalid journal token')
    return value

def name(value):
    if not isinstance(value,str) or not value or value in ('.','..') or any(c in value for c in '<>:"/\\|?*\x00') or value[-1] in ' .':
        raise ValueError('Unsafe output basename')
    stem=value.split('.')[0].upper()
    if stem in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}:raise ValueError('Reserved output basename')
    return value

def decode_identity(value):
    if value is None:return None
    result=json.loads(value)
    if not isinstance(result,list) or len(result)!=5 or any(type(x) is not int or not 0<=x<1<<32 for x in result):raise ValueError('Invalid file identity')
    return result


class RecoveryStore:
    """Caller-private state plus explicit, identity-bound output directories.

    The state directory must be access-controlled by the application. The
    database is an operational journal, not an authenticated vault or ledger.
    """
    def __init__(self,state_dir,output_roots):
        self.state=win.canonical(state_dir);self.roots=sorted((win.canonical(p) for p in output_roots),key=lambda p:str(p).casefold())
        repo=win.canonical(Path(__file__).resolve().parents[3])
        if not 1<=len(self.roots)<=16 or len({str(p).casefold() for p in self.roots})!=len(self.roots):raise ValueError('Need 1-16 distinct output roots')
        if self.state.is_relative_to(repo) or any(p.is_relative_to(repo) for p in self.roots):raise ValueError('Journal state and outputs must remain outside the source tree')
        for path in (self.state,*self.roots):win.require_local_ntfs(path)
        self._stack=ExitStack();self._lock=threading.RLock();self._attempts=set();self._db=None;self.closed=False
        try:
            with win.directory_chain(self.state.parent):win.io_path(self.state).mkdir(exist_ok=True)
            state_id=self._stack.enter_context(win.directory_chain(self.state))
            roots=[[str(p).casefold(),self._stack.enter_context(win.directory_chain(p))] for p in self.roots]
            guard=win.open_handle(self.state/'transfers.sqlite3',win.READ|win.WRITE,3,4)
            self._stack.callback(win.close,guard);win.regular(guard)
            for suffix in ('-wal','-shm','-journal'):
                path=self.state/('transfers.sqlite3'+suffix)
                try:handle=win.open_handle(path)
                except FileNotFoundError:continue
                try:win.regular(handle)
                finally:win.close(handle)
            self._db=sqlite3.connect(win.native_name(self.state/'transfers.sqlite3'),timeout=5,isolation_level=None,check_same_thread=False)
            self._db.row_factory=sqlite3.Row
            self._db.execute('PRAGMA foreign_keys=ON');self._db.execute('PRAGMA journal_mode=WAL');self._db.execute('PRAGMA synchronous=FULL')
            self._db.executescript('''CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY,transfer_id TEXT NOT NULL,lease_identity TEXT NOT NULL,state TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY,attempt TEXT NOT NULL REFERENCES attempts(id),root INTEGER NOT NULL,
                temporary TEXT NOT NULL,destination TEXT NOT NULL,identity TEXT,state TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS helpers(attempt TEXT NOT NULL REFERENCES attempts(id),pid INTEGER NOT NULL);''')
            config=json.dumps(dict(version=1,state_identity=state_id,roots=roots),sort_keys=True)
            with self.transaction():
                self._db.execute('INSERT OR IGNORE INTO metadata VALUES (?,?)',('configuration',config))
                if self._db.execute('SELECT value FROM metadata WHERE key=?',('configuration',)).fetchone()[0]!=config:
                    raise ValueError('Journal root identity or configuration changed')
        except BaseException:
            if self._db is not None:self._db.close()
            self._stack.close();self.closed=True;raise

    @contextmanager
    def transaction(self):
        if self.closed:raise RuntimeError('Journal is closed')
        with self._lock:
            self._db.execute('BEGIN IMMEDIATE')
            try:yield;self._db.execute('COMMIT')
            except BaseException:self._db.execute('ROLLBACK');raise

    def rows(self,sql,parameters=()):
        with self._lock:return self._db.execute(sql,parameters).fetchall()

    def attempt(self,transfer_id=None):
        return Transfer(self,transfer_id)

    def inspect(self):
        attempts=self.rows('SELECT id,transfer_id,state FROM attempts ORDER BY rowid LIMIT ?', (MAX_ATTEMPTS,))
        return [dict(row,artifacts=[dict(a) for a in self.rows('SELECT id,root,temporary,destination,state FROM artifacts WHERE attempt=?',(row['id'],))]) for row in attempts]

    def reap(self):
        """No scanning, recursive deletion, destination writes, or PID guesses."""
        results=[]
        for row in self.rows("SELECT * FROM attempts WHERE state NOT IN ('finished','recovered','aborted') ORDER BY rowid LIMIT ?",(MAX_ATTEMPTS,)):
            ident=token(row['id']);lease_path=self.state/('lease-'+ident)
            try:lease=win.open_handle(lease_path,win.READ|win.WRITE|win.DELETE,0)
            except OSError as error:
                state='active-or-busy' if error.winerror in (5,32,33) else 'missing-lease'
                results.append(dict(attempt=ident,state=state,artifacts=[]));continue
            entries=[];blocked=False
            try:
                if win.regular(lease)!=decode_identity(row['lease_identity']):
                    results.append(dict(attempt=ident,state='lease-identity-mismatch',artifacts=[]));continue
                for item in self.rows('SELECT * FROM artifacts WHERE attempt=?',(ident,)):
                    aid=token(item['id'])
                    expected=PREFIX+ident+'-'+aid+'.tmp'
                    if item['temporary']!=expected or type(item['root']) is not int or not 0<=item['root']<len(self.roots):
                        entries.append(dict(artifact=aid,result='invalid-record'));blocked=True;continue
                    name(item['destination'])
                    if item['state'] in ('published','discarded','removed','missing','publication-uncertain'):
                        entries.append(dict(artifact=aid,result='preserved-'+item['state']));continue
                    if item['state'] not in ('planned','writing','publish-pending','cleanup-pending'):
                        entries.append(dict(artifact=aid,result='invalid-state'));blocked=True;continue
                    outcome=win.remove_registered(self.roots[item['root']]/expected,decode_identity(item['identity']))
                    if outcome=='missing' and item['state']=='publish-pending':outcome='publication-uncertain'
                    if outcome not in ('removed','missing','publication-uncertain'):blocked=True
                    else:
                        with self.transaction():self._db.execute('UPDATE artifacts SET state=? WHERE id=?',(outcome,aid))
                    entries.append(dict(artifact=aid,result=outcome))
                with self.transaction():self._db.execute('UPDATE attempts SET state=? WHERE id=?',('blocked' if blocked else 'recovered',ident))
                if not blocked:win.delete_handle(lease)
                results.append(dict(attempt=ident,state='blocked' if blocked else 'recovered',artifacts=entries))
            finally:win.close(lease)
        return results

    def close(self):
        if self.closed:return
        if self._attempts:raise RuntimeError('Close active transfer attempts before closing the journal')
        self._db.close();self._stack.close();self.closed=True
    def __enter__(self):return self
    def __exit__(self,*exc):self.close()


class Transfer:
    def __init__(self,store,transfer_id):
        self.store=store;self.id=uuid.uuid4().hex;self.transfer_id=token(transfer_id or uuid.uuid4().hex)
        self.closed=False;self._writers=0;self._lock=threading.RLock();self._job=None;self._helper_stack=ExitStack();self._helper_paths={}
        self._lease=win.create_file(store.state/('lease-'+self.id))
        try:
            lease_id=win.regular(win.file_handle(self._lease))
            with store.transaction():store._db.execute('INSERT INTO attempts VALUES (?,?,?,?)',(self.id,self.transfer_id,json.dumps(lease_id),'active'))
        except BaseException:win.delete_handle(win.file_handle(self._lease));self._lease.close();raise
        store._attempts.add(self)

    def _ensure(self):
        if self.closed:raise RuntimeError('Transfer attempt is closed')

    def _state(self,aid,state,identity=None):
        with self.store.transaction():
            if identity is None:self.store._db.execute('UPDATE artifacts SET state=? WHERE id=?',(state,aid))
            else:self.store._db.execute('UPDATE artifacts SET state=?,identity=? WHERE id=?',(state,json.dumps(identity),aid))

    @contextmanager
    def staged_output(self,destination,overwrite=False):
        self._ensure();destination=win.canonical(destination);name(destination.name)
        try:slot=[str(p).casefold() for p in self.store.roots].index(str(destination.parent).casefold())
        except ValueError:raise ValueError('Destination parent is not an explicitly approved output root') from None
        if win.io_path(destination).exists() and not overwrite:raise FileExistsError(destination)
        aid=uuid.uuid4().hex;temporary=PREFIX+self.id+'-'+aid+'.tmp';writer=None;published=False
        with self._lock:self._writers+=1
        try:
            with self.store.transaction():
                if self.store._db.execute('SELECT count(*) FROM artifacts WHERE attempt=?',(self.id,)).fetchone()[0]>=1024:raise ValueError('Too many artifacts in one attempt')
                self.store._db.execute('INSERT INTO artifacts VALUES (?,?,?,?,?,?,?)',(aid,self.id,slot,temporary,destination.name,None,'planned'))
            writer=win.create_file(destination.parent/temporary)
            self._state(aid,'writing',win.regular(win.file_handle(writer)))
            yield writer
            writer.flush();os.fsync(writer.fileno())
            self._state(aid,'publish-pending')
            win.rename_handle(win.file_handle(writer),destination,overwrite)
            published=True
            self._state(aid,'published')
        finally:
            try:
                if writer is not None:
                    if not published:
                        try:win.delete_handle(win.file_handle(writer))
                        except OSError:self._state(aid,'cleanup-pending');raise
                        else:self._state(aid,'discarded')
                    writer.close()
            finally:
                if writer is not None and not writer.closed:writer.close()
                with self._lock:self._writers-=1

    def helper_state(self,role):
        self._ensure()
        if role not in ('client','server'):raise ValueError('Invalid helper role')
        if role in self._helper_paths:return self._helper_paths[role]
        parent=self.store.state/('attempt-'+self.id)
        win.io_path(parent).mkdir(exist_ok=True)
        with win.directory_chain(parent):
            path=parent/role;win.io_path(path).mkdir(exist_ok=True)
        self._helper_stack.enter_context(win.directory_chain(path));self._helper_paths[role]=path
        return path

    def validate_helper_state(self,path):
        path=win.canonical(path)
        if path not in (self.helper_state('client'),self.helper_state('server')):raise ValueError('Helper state must be isolated inside this attempt')

    def track_helper(self,process):
        self._ensure()
        with self._lock:
            if self._job is None:self._job=win.HelperJob()
            self._job.add(process)
            with self.store.transaction():self.store._db.execute('INSERT INTO helpers VALUES (?,?)',(self.id,process.pid))

    def close(self,success=True):
        if self.closed:return
        if self._writers:raise RuntimeError('Finish staged outputs before closing this attempt')
        try:
            if self._job is not None:self._job.close()
            with self.store.transaction():self.store._db.execute('UPDATE attempts SET state=? WHERE id=?',('finished' if success else 'interrupted',self.id))
            # A handled failure leaves no partials; retain a lease only when a
            # cleanup-pending record still needs later inspection/reclamation.
            pending=self.store.rows("SELECT id FROM artifacts WHERE attempt=? AND state NOT IN ('published','discarded')",(self.id,))
            if not pending:
                with self.store.transaction():self.store._db.execute('UPDATE attempts SET state=? WHERE id=?',('finished' if success else 'aborted',self.id))
                win.delete_handle(win.file_handle(self._lease))
        finally:
            self._helper_stack.close()
            self._lease.close();self.closed=True;self.store._attempts.discard(self)
    def __enter__(self):self._ensure();return self
    def __exit__(self,kind,*exc):self.close(kind is None)
