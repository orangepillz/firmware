"""Shared isolated-regtest fixture for Q recovery and live-payment acceptance.

Ordinary funding/mining is test-only; no PQSB secrets enter this helper.
"""
import json
from pathlib import Path
import subprocess
import time


def git_metadata(repository, prefix):
    """Record source edits separately from initialized dependency patches.

    Ignore generated/untracked files. Gitlink HEAD deviations are retained in
    submodule status; tracked patches inside initialized submodules are explicit.
    """
    repository = Path(repository).resolve()
    def git(path, *arguments):
        return subprocess.check_output(['git', '-C', str(path), *arguments], text=True)
    def tracked(path):
        return git(path, 'status', '--porcelain', '--untracked-files=no',
                   '--ignore-submodules=all').splitlines()
    patches = {}
    def dependencies(path):
        for entry in git(path, 'ls-files', '--stage', '-z').split('\0'):
            if not entry:
                continue
            metadata, name = entry.split('\t', 1)
            if metadata.split()[0] != '160000':
                continue
            child = path / name
            if not (child / '.git').exists():
                continue  # never let git -C fall back to the parent repository
            patches[str(child.relative_to(repository))] = tracked(child)
            dependencies(child)
    dependencies(repository)
    return {
        prefix + '_commit': git(repository, 'rev-parse', 'HEAD').strip(),
        prefix + '_tracked_dirty': tracked(repository),
        prefix + '_submodule_status': git(repository, 'submodule', 'status', '--recursive').splitlines(),
        prefix + '_submodule_tracked_dirty': patches,
    }


class IsolatedCore:
    """Harness-only ordinary funding/miner wallet; never receives PQSB secrets.

    A fresh local datadir and no P2P isolate all generated coins from other nodes.
    Legacy must explicitly select a distinct nonstandard node. This is not a
    companion RPC capability or a claim of ordinary Legacy relay support.
    """
    RPC_TIMEOUT = 30
    START_TIMEOUT = 30
    STOP_TIMEOUT = 2
    SHUTDOWN_TIMEOUT = 15
    KILL_TIMEOUT = 5

    def __init__(self, binaries, directory, legacy=False):
        self.bin, self.directory, self.legacy = binaries.resolve(), directory, legacy
        self.process = self.log = self.rpc = None
    def call(self, method, *params, wallet=False, timeout=None):
        command = [str(self.bin/'bitcoin-cli'), '-regtest', '-datadir='+str(self.directory), '-rpcport='+str(self.port)]
        if wallet: command.append('-rpcwallet=funder')
        command.append(method)
        command.extend(json.dumps(v, separators=(',', ':')) if not isinstance(v,str) else v for v in params)
        value = subprocess.check_output(command, text=True, stderr=subprocess.PIPE,
            timeout=self.RPC_TIMEOUT if timeout is None else timeout).strip()
        if not value:
            return None  # bitcoin-cli prints an empty response for JSON null
        try: return json.loads(value)
        except json.JSONDecodeError: return value
    def __enter__(self):
        import socket
        self.directory.mkdir(mode=0o700)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0)); self.port=sock.getsockname()[1]
        self.log=(self.directory/'process.log').open('w')
        try:
            self.process=subprocess.Popen([str(self.bin/'bitcoind'), '-regtest', '-datadir='+str(self.directory),
                '-server=1', '-listen=0', '-connect=0', '-dnsseed=0', '-discover=0', '-networkactive=0',
                '-rpcbind=127.0.0.1', '-rpcallowip=127.0.0.1', '-rpcport='+str(self.port),
                '-txindex=0', '-prune=0', '-fallbackfee=0.00001000',
                '-acceptnonstdtxn='+str(int(self.legacy))], stdout=self.log, stderr=subprocess.STDOUT)
            end=time.monotonic()+self.START_TIMEOUT
            while True:
                remaining = end-time.monotonic()
                if remaining <= 0: raise TimeoutError('isolated Core startup deadline')
                try: info=self.call('getblockchaininfo', timeout=min(2, remaining)); break
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    if self.process.poll() is not None or time.monotonic()>end: raise
                    time.sleep(.1)
            from qsb2.coldcard.chain import CoreRPC, GENESIS
            assert info['chain']=='regtest' and info['blocks']==0
            assert self.call('getblockhash',0)==GENESIS['regtest']
            self.rpc=CoreRPC('regtest',self.directory/'regtest/.cookie','http://127.0.0.1:'+str(self.port))
            self.call('createwallet','funder')
            self.miner=self.call('getnewaddress','miner','bech32',wallet=True)
            self.call('generatetoaddress',101,self.miner)
            self.recipient=self.call('getnewaddress','recipient','bech32',wallet=True)
            return self
        except BaseException:
            self.__exit__(None,None,None); raise
    def __exit__(self,*_):
        try:
            if self.process is not None and self.process.poll() is None:
                try: self.call('stop', timeout=self.STOP_TIMEOUT)
                except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    self.process.terminate()
                try: self.process.wait(timeout=self.SHUTDOWN_TIMEOUT)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=self.KILL_TIMEOUT)
        finally:
            try:
                if self.rpc is not None: self.rpc.close()
            finally:
                if self.log is not None: self.log.close()
    def fund(self, script):
        from qsb2.coldcard import payment
        raw=payment.serialize_tx(dict(version=2,locktime=0,inputs=[],outputs=[(100000,script)]))
        funded=self.call('fundrawtransaction',raw.hex(),{'fee_rate':1},wallet=True)
        signed=self.call('signrawtransactionwithwallet',funded['hex'],wallet=True)
        assert signed['complete']
        raw=bytes.fromhex(signed['hex'])
        tx=payment.parse_tx(raw)
        indexes=[i for i,o in enumerate(tx['outputs']) if o==(100000,script)]
        assert len(indexes)==1
        check=self.rpc.preflight(raw)
        assert check['allowed'], check
        txid=self.call('sendrawtransaction',raw.hex())
        assert txid==payment.txid(raw)
        block=self.call('generatetoaddress',1,self.miner)[0]
        # txindex deliberately disabled: retrieve by confirmed block explicitly.
        assert self.call('getrawtransaction',txid,False,block)==raw.hex()
        return raw,indexes[0],block


def scan_recovery_wallets(store, core, *, per_wallet=False, timeout=600):
    """Scan exact finite recovery coverage using the production bulk API by default.

    The diagnostic mode retains individual production chain.scan calls. Both modes
    require current complete observations and return the same public owned coins.
    """
    from qsb2.coldcard.web import WatchApp
    from qsb2.coldcard.chain import scan
    started=time.monotonic()
    if per_wallet:
        for wallet in store.wallets():
            observed=scan(wallet,core.rpc,max_blocks=2000)
            assert observed['status']=='current',observed
            assert store.save_observation(wallet['wallet_id'],wallet['generation'],observed)
        report=dict(mode='per-wallet-diagnostic')
    else:
        app=WatchApp(store,{'regtest':core.rpc})
        report=app.route('/api/watch/discovery/scan',{'network':'regtest'})
        while report['running']:
            if time.monotonic()-started>timeout:
                app.route('/api/watch/discovery/scan/cancel',{'network':'regtest'})
                raise TimeoutError('recovery bulk scan exceeded explicit bound')
            time.sleep(.1)
            report=app.route('/api/watch/discovery/scan/status',{'network':'regtest'})
        assert report['status']=='complete',report
        report=dict(report,mode='bulk-api')
    coins=[]
    wallets=store.wallets()
    assert len(wallets)==104
    for wallet in wallets:
        assert wallet['discovery']['ranges']=={'receive':[['0','15']],'change':[['0','15']]}
        view=wallet['observation_view']
        assert view['status']=='current' and view['complete_history'] and not view['provisional'],view
        coins.extend(dict(coin,wallet_id=wallet['wallet_id']) for coin in view['utxos'])
    report['elapsed_seconds']=time.monotonic()-started
    return coins,report
