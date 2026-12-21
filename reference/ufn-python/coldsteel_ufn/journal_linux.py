# SPDX-License-Identifier: Apache-2.0
"""Opt-in Linux/ext4 private-root transfer journal; no partial promotion."""
from contextlib import contextmanager
import json,os,re,sqlite3,subprocess,sys,threading,uuid
from pathlib import Path
from . import linux_fs as fs

TOKEN=re.compile(r'^[0-9a-f]{32}$');PREFIX='.coldsteel-journal-';MAX_ATTEMPTS=1024
def token(value):
    if not isinstance(value,str) or not TOKEN.fullmatch(value):raise ValueError('Invalid journal token')
    return value
def name(value):
    if not isinstance(value,str) or not value or value in ('.','..') or '/' in value or '\x00' in value or len(os.fsencode(value))>240:raise ValueError('Unsafe output basename')
    return value

class RecoveryStore:
    """Operational metadata only; roots/state must be private local ext4."""
    def __init__(self,state_dir,output_roots):
        self.state=fs.canonical(state_dir);self.roots=sorted((fs.canonical(p) for p in output_roots),key=str)
        repo=fs.canonical(Path(__file__).resolve().parents[3])
        if not 1<=len(self.roots)<=16 or len(set(self.roots))!=len(self.roots):raise ValueError('Need 1-16 distinct roots')
        if self.state.is_relative_to(repo) or any(p.is_relative_to(repo) for p in self.roots):raise ValueError('State and outputs must be outside source')
        self._lock=threading.RLock();self._attempts=set();self._dirs=[];self._db=None;self.closed=False
        try:
            parent=fs.Directory(self.state.parent,private=False)
            try:
                try:os.mkdir(self.state.name,0o700,dir_fd=parent.fd)
                except FileExistsError:pass
            finally:parent.close()
            self._state=fs.Directory(self.state);self._dirs.append(self._state)
            self._roots=[]
            for path in self.roots:
                directory=fs.Directory(path);self._roots.append(directory);self._dirs.append(directory)
            for suffix in ('','-wal','-shm','-journal'):
                try:fd=self._state.open('transfers.sqlite3'+suffix,os.O_RDWR|(os.O_CREAT if not suffix else 0))
                except FileNotFoundError:continue
                try:fs.regular(fd)
                finally:os.close(fd)
            self._db=sqlite3.connect('/proc/self/fd/'+str(self._state.fd)+'/transfers.sqlite3',timeout=5,isolation_level=None,check_same_thread=False)
            self._db.row_factory=sqlite3.Row
            self._db.execute('PRAGMA foreign_keys=ON');mode=self._db.execute('PRAGMA journal_mode=WAL').fetchone()[0]
            if mode!='wal':raise ValueError('WAL journal mode is required')
            self._db.execute('PRAGMA synchronous=FULL')
            self._db.executescript('''CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY,transfer_id TEXT NOT NULL,lease_identity TEXT NOT NULL,state TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY,attempt TEXT NOT NULL REFERENCES attempts(id),root INTEGER NOT NULL,
                temporary TEXT NOT NULL,destination TEXT NOT NULL,identity TEXT,state TEXT NOT NULL,quarantine TEXT NOT NULL);''')
            config=json.dumps(dict(platform='linux-ext4-v1',state_identity=self._state.identity,roots=[[str(p),d.identity] for p,d in zip(self.roots,self._roots)]),sort_keys=True)
            with self.transaction():
                self._db.execute('INSERT OR IGNORE INTO metadata VALUES (?,?)',('configuration',config))
                if self._db.execute('SELECT value FROM metadata WHERE key=?',('configuration',)).fetchone()[0]!=config:raise ValueError('Journal root identity/configuration changed')
        except BaseException:
            if self._db is not None:self._db.close()
            for directory in reversed(self._dirs):directory.close()
            self.closed=True;raise
    def check(self):
        if self.closed:raise RuntimeError('Journal is closed')
        for directory in self._dirs:directory.check()
    @contextmanager
    def transaction(self):
        with self._lock:
            self.check();self._db.execute('BEGIN IMMEDIATE')
            try:yield;self._db.execute('COMMIT')
            except BaseException:self._db.execute('ROLLBACK');raise
    def rows(self,sql,parameters=()):
        with self._lock:self.check();return self._db.execute(sql,parameters).fetchall()
    def attempt(self,transfer_id=None):return Transfer(self,transfer_id)
    def inspect(self):
        return [dict(row,artifacts=[dict(a) for a in self.rows('SELECT id,root,temporary,destination,state FROM artifacts WHERE attempt=?',(row['id'],))]) for row in self.rows('SELECT id,transfer_id,state FROM attempts ORDER BY rowid LIMIT ?',(MAX_ATTEMPTS,))]
    def reap(self):
        results=[]
        for row in self.rows("SELECT * FROM attempts WHERE state NOT IN ('finished','recovered','aborted') ORDER BY rowid LIMIT ?",(MAX_ATTEMPTS,)):
            attempt=token(row['id']);lease_name='lease-'+attempt
            try:lease=self._state.open(lease_name,os.O_RDWR)
            except OSError:
                results.append(dict(attempt=attempt,state='missing-or-unsafe-lease',artifacts=[]));continue
            entries=[];blocked=False
            try:
                try:fs.lock(lease)
                except BlockingIOError:
                    results.append(dict(attempt=attempt,state='active-or-busy',artifacts=[]));continue
                try:lease_identity=fs.regular(lease)
                except ValueError:
                    state='already-recovered' if os.fstat(lease).st_nlink==0 else 'unsafe-lease'
                    results.append(dict(attempt=attempt,state=state,artifacts=[]));continue
                if lease_identity!=fs.decode(row['lease_identity']):
                    results.append(dict(attempt=attempt,state='lease-identity-mismatch',artifacts=[]));continue
                for item in self.rows('SELECT * FROM artifacts WHERE attempt=?',(attempt,)):
                    aid=token(item['id']);temporary=PREFIX+attempt+'-'+aid+'.tmp';quarantine='.coldsteel-reap-'+attempt+'-'+aid+'.tmp'
                    if item['temporary']!=temporary or item['quarantine']!=quarantine or type(item['root']) is not int or not 0<=item['root']<len(self._roots):
                        entries.append(dict(artifact=aid,result='invalid-record'));blocked=True;continue
                    name(item['destination'])
                    if item['state'] in ('published','discarded','removed','missing','publication-uncertain'):
                        entries.append(dict(artifact=aid,result='preserved-'+item['state']));continue
                    if item['state'] not in ('planned','writing','publish-pending','cleanup-pending'):
                        entries.append(dict(artifact=aid,result='invalid-state'));blocked=True;continue
                    # The quarantine name is deterministic, registered before
                    # cleanup, and checked again after any interrupted rename.
                    outcome=fs.remove_registered(self._roots[item['root']],temporary,fs.decode(item['identity']),quarantine)
                    if outcome=='missing' and item['state']=='publish-pending':outcome='publication-uncertain'
                    if outcome not in ('removed','missing','publication-uncertain'):blocked=True
                    else:
                        with self.transaction():self._db.execute('UPDATE artifacts SET state=? WHERE id=?',(outcome,aid))
                    entries.append(dict(artifact=aid,result=outcome))
                with self.transaction():self._db.execute('UPDATE attempts SET state=? WHERE id=?',('blocked' if blocked else 'recovered',attempt))
                if not blocked:os.unlink(lease_name,dir_fd=self._state.fd);os.fsync(self._state.fd)
                results.append(dict(attempt=attempt,state='blocked' if blocked else 'recovered',artifacts=entries))
            finally:os.close(lease)
        return results
    def close(self):
        if self.closed:return
        if self._attempts:raise RuntimeError('Close active attempts first')
        self._db.close()
        for directory in reversed(self._dirs):directory.close()
        self.closed=True
    def __enter__(self):return self
    def __exit__(self,*exc):self.close()

class Transfer:
    def __init__(self,store,transfer_id):
        store.check();self.store=store;self.id=uuid.uuid4().hex;self.transfer_id=token(transfer_id or uuid.uuid4().hex)
        self.closed=False;self._writers=0;self._lock=threading.RLock();self._helpers=[];self._helper_dirs=[];self._helper_paths={}
        self._lease_name='lease-'+self.id;self._lease=store._state.open(self._lease_name,os.O_RDWR|os.O_CREAT|os.O_EXCL)
        try:
            fs.lock(self._lease);lease_id=fs.regular(self._lease)
            os.fsync(self._lease);os.fsync(store._state.fd)
            with store.transaction():store._db.execute('INSERT INTO attempts VALUES (?,?,?,?)',(self.id,self.transfer_id,json.dumps(lease_id),'active'))
        except BaseException:os.close(self._lease);raise
        store._attempts.add(self)
    def _ensure(self):
        if self.closed:raise RuntimeError('Attempt is closed')
        self.store.check()
    def _state(self,aid,state,identity=None):
        with self.store.transaction():
            if identity is None:self.store._db.execute('UPDATE artifacts SET state=? WHERE id=?',(state,aid))
            else:self.store._db.execute('UPDATE artifacts SET state=?,identity=? WHERE id=?',(state,json.dumps(identity),aid))
    @contextmanager
    def staged_output(self,destination,overwrite=False):
        self._ensure();destination=fs.canonical(destination);name(destination.name)
        try:slot=self.store.roots.index(destination.parent)
        except ValueError:raise ValueError('Destination parent is not an approved root') from None
        directory=self.store._roots[slot]
        if not overwrite:
            try:os.stat(destination.name,dir_fd=directory.fd,follow_symlinks=False)
            except FileNotFoundError:pass
            else:raise FileExistsError(destination)
        aid=uuid.uuid4().hex;temporary=PREFIX+self.id+'-'+aid+'.tmp';quarantine='.coldsteel-reap-'+self.id+'-'+aid+'.tmp'
        writer=None;published=False
        with self._lock:self._writers+=1
        try:
            with self.store.transaction():
                if self.store._db.execute('SELECT count(*) FROM artifacts WHERE attempt=?',(self.id,)).fetchone()[0]>=1024:raise ValueError('Too many artifacts')
                self.store._db.execute('INSERT INTO artifacts VALUES (?,?,?,?,?,?,?,?)',(aid,self.id,slot,temporary,destination.name,None,'planned',quarantine))
            fd=directory.open(temporary,os.O_RDWR|os.O_CREAT|os.O_EXCL)
            try:fs.lock(fd);writer=os.fdopen(fd,'w+b')
            except BaseException:os.close(fd);raise
            self._state(aid,'writing',fs.regular(writer.fileno()));os.fsync(directory.fd)
            yield writer
            writer.flush();os.fsync(writer.fileno());self._ensure();self._state(aid,'publish-pending')
            fs.rename(directory.fd,temporary,directory.fd,destination.name,overwrite);published=True
            os.fsync(directory.fd);self._state(aid,'published')
        finally:
            try:
                if writer is not None:
                    if not published:
                        try:
                            # Same lease/private-root boundary as orphan cleanup.
                            expected=fs.regular(writer.fileno());writer.close()
                            outcome=fs.remove_registered(directory,temporary,expected,quarantine)
                            if outcome not in ('removed','missing'):raise OSError('Cleanup refused: '+outcome)
                            self._state(aid,'discarded')
                        except BaseException:
                            self._state(aid,'cleanup-pending');raise
                    writer.close()
            finally:
                if writer is not None and not writer.closed:writer.close()
                with self._lock:self._writers-=1
    def helper_state(self,role):
        self._ensure()
        if role not in ('client','server'):raise ValueError('Invalid helper role')
        if role in self._helper_paths:return self._helper_paths[role]
        parent='attempt-'+self.id
        try:os.mkdir(parent,0o700,dir_fd=self.store._state.fd)
        except FileExistsError:pass
        anchor=fs.Directory(self.store.state/parent)
        try:
            try:os.mkdir(role,0o700,dir_fd=anchor.fd)
            except FileExistsError:pass
        finally:anchor.close()
        path=self.store.state/parent/role;self._helper_dirs.append(fs.Directory(path));self._helper_paths[role]=path
        return path
    def validate_helper_state(self,path):
        if fs.canonical(path) not in (self.helper_state('client'),self.helper_state('server')):raise ValueError('Helper state must belong to this attempt')
    def helper_command(self,executable):
        self._ensure();return [sys.executable,'-B',str(Path(__file__).with_name('helper_linux.py')),str(os.getpid()),str(Path(executable).resolve(strict=True))]
    def track_helper(self,process):
        self._ensure()
        if not isinstance(process,subprocess.Popen):raise ValueError('Expected the retained exact child object')
        self._helpers.append((process,os.pidfd_open(process.pid,0)))
    def close(self,success=True):
        if self.closed:return
        if self._writers:raise RuntimeError('Finish staged outputs first')
        try:
            for process,pidfd in self._helpers:
                try:
                    if process.poll() is None:
                        process.terminate()
                        try:process.wait(timeout=2)
                        except subprocess.TimeoutExpired:process.kill();process.wait(timeout=2)
                finally:os.close(pidfd)
            pending=self.store.rows("SELECT id FROM artifacts WHERE attempt=? AND state NOT IN ('published','discarded')",(self.id,))
            with self.store.transaction():self.store._db.execute('UPDATE attempts SET state=? WHERE id=?',('interrupted' if pending else ('finished' if success else 'aborted'),self.id))
            if not pending:os.unlink(self._lease_name,dir_fd=self.store._state.fd);os.fsync(self.store._state.fd)
        finally:
            for directory in self._helper_dirs:directory.close()
            os.close(self._lease);self.closed=True;self.store._attempts.discard(self)
    def __enter__(self):self._ensure();return self
    def __exit__(self,kind,*exc):self.close(kind is None)
