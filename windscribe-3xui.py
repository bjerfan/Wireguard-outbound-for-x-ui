#!/usr/bin/python3 -I
"""Ubuntu native Windscribe installer. List, install, switch, restore, remove or print Freedom JSON."""
import base64, configparser, ipaddress, json, os, re, secrets, shutil, signal
import subprocess as sp
import sys, tempfile, time
from pathlib import Path

WG = Path('/etc/wireguard')
UNITS = Path('/etc/systemd/system')
os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C',
                  DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l')
os.umask(0o077)

def check(ok, message):
    if not ok:
        raise RuntimeError(message)

def cmd(*args, optional=False, timeout=20, data=None):
    r = sp.run(args, input=data or '', text=True, stdout=sp.PIPE,
               stderr=sp.PIPE, timeout=timeout)
    if r.returncode:
        if optional:
            return ''
        raise RuntimeError('Command failed: ' + ' '.join(args[:4]) +
                           ' (exit %s). Check the local service log. Do not share keys.' % r.returncode)
    return r.stdout.strip()

def source(s):
    p = Path(s.strip().strip("\"'")).expanduser()
    if p.is_dir():
        files = [q for q in p.glob('*.conf') if q.is_file()]
        check(len(files)==1, 'Directory must contain exactly one .conf. Otherwise give the full file path.')
        p=files[0]
    check(p.is_file() and 0 < p.stat().st_size < 65536, 'Expected a small WireGuard .conf file.')
    return p.resolve()

def profile(p):
    c=configparser.ConfigParser(interpolation=None, inline_comment_prefixes=('#',';'))
    try:
        c.read_string(p.read_text(encoding='utf-8-sig'))
        check(set(c.sections())=={'Interface','Peer'} and not c.defaults(),
              'Expected exactly one [Interface] and one [Peer].')
        a,b=c['Interface'],c['Peer']
        ips=[ipaddress.ip_interface(x.strip()) for x in a['Address'].split(',')]
        v4=[i for i in ips if i.version==4]
        check(len(v4)==1 and v4[0].network.prefixlen==32 and
              v4[0].ip in ipaddress.ip_network('100.64.0.0/10'),
              'Expected one Windscribe IPv4 address in 100.64.0.0/10 with /32.')
        check('0.0.0.0/0' in [x.strip() for x in b['AllowedIPs'].split(',')],
              'Input must allow IPv4 default traffic.')
        host,port=b['Endpoint'].rsplit(':',1)
        check(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host)
              and re.fullmatch('[0-9]{1,5}',port) and 1<=int(port)<=65535,
              'Invalid endpoint. Expected a hostname or IPv4 address and port.')
        keys=[]
        for section,k in [(a,'PrivateKey'),(b,'PublicKey'),(b,'PresharedKey')]:
            key=section[k].strip()
            if key.endswith('=\\'):
                print('Removing one trailing backslash from '+k+' in the generated copy.')
                key=key[:-1]
            check(re.fullmatch('[A-Za-z0-9+/]{43}=',key),k+' has invalid format.')
            raw=base64.b64decode(key,validate=True)
            check(len(raw)==32 and any(raw) and base64.b64encode(raw).decode()==key,
                  k+' is invalid.')
            keys.append(key)
        return (str(v4[0].ip),host+':'+port,*keys)
    except (ValueError, KeyError, configparser.Error):
        raise RuntimeError('Cannot parse this profile. Use the original Windscribe WireGuard download.') from None

def addresses():
    return [(d['ifname'],a['local']) for d in json.loads(cmd('ip','-j','-4','addr','show'))
            for a in d.get('addr_info',[]) if 'local' in a]

def public(addr=None):
    for url in ('https://api.ipify.org','https://checkip.amazonaws.com'):
        args=['curl','-q','-4','-fsS','--noproxy','*','--max-time','8']
        if addr:
            args+=['--interface',addr]
        value=cmd(*args,url,optional=True)
        try:
            if ipaddress.IPv4Address(value).is_global:
                return value
        except ValueError:
            pass
    raise RuntimeError('Cannot verify '+('tunnel' if addr else 'ordinary')+' public IPv4 via HTTPS.')

def outbound(dev,ip):
    return {'tag':'Native-WG-USA'+dev[6:], 'protocol':'freedom','sendThrough':ip,
            'settings':{},'streamSettings':{'sockopt':{'interface':dev,'domainStrategy':'ForceIPv4'}}}

def render(info,dev,t,r):
    ip,endpoint,private,peer,psk=info
    rule=f'priority {r} from {ip}/32 lookup {t}'
    ban=f'priority {r+1} from {ip}/32 prohibit'
    config=f"""[Interface]
PrivateKey = {private}
Address = {ip}/32
MTU = 1380
Table = {t}
PostUp = ip -4 rule add {rule}
PostDown = ip -4 rule del {rule}

[Peer]
PublicKey = {peer}
PresharedKey = {psk}
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint}
PersistentKeepalive = 25
"""
    unit=f"""[Unit]
Description=Windscribe source protection for {dev}
Before=wg-quick@{dev}.service x-ui.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip -4 rule add {ban}
ExecStop=/usr/sbin/ip -4 rule del {ban}

[Install]
WantedBy=multi-user.target
"""
    dep=f"""[Unit]
Requires={dev}-killswitch.service
After={dev}-killswitch.service

[Service]
ExecStartPre=/usr/bin/sed -i "/^[[:space:]]*DNS[[:space:]]*=/Id" /etc/wireguard/{dev}.conf
ExecStartPost=-/usr/bin/resolvectl default-route {dev} no
"""
    return config,unit,dep

def paths(dev):
    return (WG/(dev+'.conf'),UNITS/(dev+'-killswitch.service'),
            UNITS/('wg-quick@'+dev+'.service.d')/'protection.conf')

def newslot():
    rules=cmd('ip','-4','rule','show')
    routes=cmd('ip','-4','route','show','table','all')
    reserved=set()
    for f in WG.glob('*.conf'):
        for line in f.read_text(errors='replace').splitlines():
            match=re.match(r'(?i)^\s*Table\s*=\s*(\d+)\b',line)
            if match:
                reserved.add(int(match[1]))
    links={i['ifname'] for i in json.loads(cmd('ip','-j','link','show'))}
    units=cmd('systemctl','list-unit-files','--no-legend','--no-pager')
    for n in range(100):
        dev='wg-usa'+(str(n+1) if n else '')
        t,r=51888+n,10088+2*n
        cfg,guard,dep=paths(dev)
        if t in reserved or dev in links or any(os.path.lexists(p) for p in (cfg,guard,dep.parent)):
            continue
        if any(os.path.lexists(p) for p in schedule_paths(dev)+watch_paths(dev)):
            continue
        if any(s in units for s in (dev+'-killswitch.service','wg-quick@'+dev+'.service')):
            continue
        if re.search(rf'(?m)^({r}|{r+1}):|\b{t}\b',rules+'\n'+routes):
            continue
        if cmd('ip','-4','route','show','table',str(t),optional=True):
            continue
        return dev,t,r
    raise RuntimeError('No free interface and routing table pair.')

def filesafe(p,body,mode=0o600):
    with p.open('x',encoding='utf-8',newline='\n') as f:
        f.write(body)
        os.fchmod(f.fileno(),mode)

def verify(dev,ip,normal,default):
    check(cmd('ip','-4','route','show','default')==default,'Default route changed.')
    route=cmd('ip','-4','route','get','1.1.1.1','from',ip)
    check(' dev '+dev+' ' in ' '+route+' ','Unexpected tunnel route.')
    vpn=public(ip)
    check(vpn!=normal,'Tunnel returned the ordinary public IP.')
    check(public()==normal,'Ordinary public IP changed.')
    hs=cmd('wg','show',dev,'latest-handshakes').split()
    check(len(hs)==2 and int(hs[1])>0,'Missing WireGuard handshake.')
    print('Ordinary IPv4:',normal,'   Windscribe IPv4:',vpn)

def show(dev,ip,existing=False):
    print('\n3x-ui > Xray Settings > Outbounds > JSON')
    if existing:
        print('Edit the matching outbound. Keep its original tag if customized. Do not duplicate it.')
    else:
        print('Append as a separate outbound. Keep the existing default first.')
    print('Check balancer prefixes and test one client before migrating any rules.\n')
    print(json.dumps(outbound(dev,ip),indent=2))

def watch_paths(dev):
    schedule_paths(dev)  # Validate the interface name before building paths.
    stem='windscribe-watch-'+dev
    return UNITS/(stem+'.timer'),UNITS/(stem+'.service'),WG/('.'+stem+'.py')

def watch_units(dev):
    timer,service,script=watch_paths(dev)
    return f"""[Unit]
Description=Monitor Windscribe {dev}

[Timer]
OnActiveSec=15s
OnUnitInactiveSec=60s
AccuracySec=2s
Unit={service.name}

[Install]
WantedBy=timers.target
""",f"""[Unit]
Description=Check Windscribe {dev} connectivity
After=network-online.target

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -I -u {script} --watch {dev}
TimeoutStartSec=180s
"""

def watch_present(dev):
    files=watch_paths(dev)
    if not any(os.path.lexists(f) for f in files):
        return False
    check(all(f.is_file() and not f.is_symlink() for f in files) and
          tuple(f.read_text() for f in files[:2])==watch_units(dev),
          'Unexpected watchdog files. Inspect them before changing the monitor.')
    return True

def watch_state(dev):
    return Path('/run')/('windscribe-watch-'+dev+'.json')

def watch_label(dev):
    try:
        if not watch_present(dev):
            return 'off'
        timer=watch_paths(dev)[0].name
        if cmd('systemctl','is-active',timer,optional=True)!='active':
            return 'inactive'
        state=watch_state(dev)
        if not state.exists():
            return 'starting'
        if time.time()-state.stat().st_mtime>240:
            return 'stale'
        return 'on: '+json.loads(state.read_text())['status']
    except (OSError,ValueError,RuntimeError,KeyError):
        return 'check files'

def watch_config(dev,enable):
    files=watch_paths(dev)
    timer=files[0].name
    exists=watch_present(dev)
    if not exists and not enable:
        print('Already off.')
        return
    if enable:
        protect_dns(dev)
        if not exists:
            for unit in files[:2]:
                check(not cmd('systemctl','show','-p','FragmentPath','--value',unit.name,optional=True),
                      'Another systemd unit has the same name.')
        bodies=(*watch_units(dev),Path(__file__).read_text(encoding='utf-8'))
    previous=[p.read_text() for p in files] if exists else []
    was_enabled=exists and cmd('systemctl','is-enabled',timer,optional=True)=='enabled'
    was_active=exists and cmd('systemctl','is-active',timer,optional=True)=='active'
    try:
        if exists:
            cmd('systemctl','disable','--now',timer)
        for i,path in enumerate(files):
            if enable:
                replace_unit(path,bodies[i],0o600 if i==2 else 0o644)
            else:
                path.unlink()
        cmd('systemctl','daemon-reload')
        if enable:
            cmd('systemctl','enable','--now',timer)
            cmd('systemctl','is-active','--quiet',timer)
            cmd('systemctl','is-enabled','--quiet',timer)
    except BaseException:
        cmd('systemctl','disable','--now',timer,optional=True)
        for i,path in enumerate(files):
            if exists:
                replace_unit(path,previous[i],0o600 if i==2 else 0o644)
            else:
                path.unlink(missing_ok=True)
        cmd('systemctl','daemon-reload')
        if was_enabled:
            cmd('systemctl','enable',timer)
        if was_active:
            cmd('systemctl','start',timer)
        raise
    if not enable or not exists:
        watch_state(dev).unlink(missing_ok=True)
    print(dev,'watchdog enabled at boot and running.' if enable else 'watchdog disabled.')

def probe(dev=None,ip=None):
    # First request is independent of host DNS. No redirects, proxies or insecure TLS.
    for url in ('https://1.1.1.1/cdn-cgi/trace','https://checkip.amazonaws.com/'):
        args=['curl','-q','-4','--noproxy','*','--connect-timeout','4','--max-time','7',
              '--max-filesize','8192','-fsS']
        if dev:
            args+=['--interface',ip]
        try:
            body=cmd(*args,url,optional=True,timeout=9)
            if 'cdn-cgi' in url:
                body=next((line[3:] for line in body.splitlines() if line.startswith('ip=')),'')
            if ipaddress.IPv4Address(body).is_global:
                return True
        except (ValueError,sp.TimeoutExpired):
            pass
    return False

def watch_diagnostics(dev):
    stamp=cmd('wg','show',dev,'latest-handshakes',optional=True).split()
    age=str(max(0,int(time.time())-int(stamp[1])))+'s' if len(stamp)==2 and stamp[1].isdigit() and stamp[1]!='0' else 'unknown'
    print('Last handshake age:',age)
    try:
        rows=[l.split() for l in Path('/proc/net/snmp').read_text().splitlines() if l.startswith('Udp:')]
        stats=dict(zip(*rows))
        print('Host UDP totals:',{k:stats.get(k) for k in ('RcvbufErrors','SndbufErrors')})
    except (OSError,ValueError):
        pass

def watch_check(dev,automatic=False):
    info,t,r=managed(dev)
    ip=info[0]
    unit='wg-quick@'+dev+'.service'
    state=watch_state(dev)
    now=int(time.monotonic())
    previous=json.loads(state.read_text()) if automatic and state.is_file() else {}
    last=previous.get('restart',-1000)
    failures=0
    def report(status,message):
        print(dev,message)
        if automatic:
            replace_unit(state,json.dumps(dict(status=status,failures=failures,restart=last,
                                                tick=now,ip=ip,session=session)),0o600)
    session=cmd('systemctl','show','--property=InvocationID','--value',unit,optional=True)
    active=cmd('systemctl','show','--property=ActiveState','--value',unit,optional=True)
    if active!='active':
        return report('stopped','Service '+(active or 'unknown')+'. No automatic start.')
    def safe():
        if [d for d,a in addresses() if a==ip]!=[dev]:
            return False
        rules=cmd('ip','-4','rule','show').splitlines()
        route=cmd('ip','-4','route','get','1.1.1.1','from',ip,optional=True)
        return (' dev '+dev+' ' in ' '+route+' ' and
                any(l.startswith(str(r+1)+':') and 'from '+ip+' ' in l and 'prohibit' in l for l in rules)
                and cmd('wg','show',dev,'public-key',optional=True)==cmd('wg','pubkey',data=info[2]+'\n'))
    if not safe():
        return report('check routing','Missing or mismatched address, route, key or source guard. No probes or restart.')
    if probe(dev,ip):
        return report('OK','Tunnel HTTPS OK.')
    watch_diagnostics(dev)
    if not probe():
        return report('host failure','Ordinary HTTPS also failed. Restart skipped.')
    host=info[1].rsplit(':',1)[0]
    try:
        dns=cmd('getent','ahostsv4',host,timeout=7,optional=True)
    except sp.TimeoutExpired:
        dns=''
    if not dns:
        return report('DNS failure','Endpoint DNS failed. Restart skipped.')
    if not automatic:
        return report('failed','Tunnel HTTPS failed; ordinary HTTPS works. Diagnostic only.')
    if previous.get('ip')==ip and previous.get('session')==session and 0<=now-previous['tick']<=180:
        failures=previous.get('failures',0)
    failures=min(3,failures+1)
    if failures<3:
        return report('fail '+str(failures)+'/3','Both tunnel probes failed: '+str(failures)+'/3.')
    if now-last<900:
        return report('cooldown','Still failing. Automatic restart limited to once per 15 minutes.')
    if not safe() or not session or session!=cmd('systemctl','show','--property=InvocationID','--value',unit):
        failures=0
        return report('changed','Interface or service changed. Restart skipped.')
    if probe(dev,ip):
        failures=0
        return report('OK','Connection recovered before restart.')
    last=now
    failures=0
    report('restarting','Three failed checks. Restarting selected tunnel only.')
    try:
        cmd('systemctl','try-restart',unit,timeout=75)
        if safe() and probe(dev,ip):
            return report('OK','Automatic restart restored HTTPS.')
    except (RuntimeError,sp.TimeoutExpired):
        pass
    report('check failed','Restart did not restore verified connectivity. Inspect systemctl status '+unit)

def watch_menu(dev):
    print(dev,'watchdog:',watch_label(dev))
    print('Checks every minute. Three failures can restart this tunnel and interrupt its connections.')
    print('1  Enable or update watchdog\n2  Check now (no restart)\n3  Recent logs\n4  Disable watchdog\n0  Back')
    choice=input('Option: ').strip()
    if choice=='0':
        return
    if choice=='3':
        print(cmd('journalctl','--no-pager','-n','25','-u',watch_paths(dev)[1].name))
        return
    check(choice in ('1','2','4'),'Invalid option.')
    with tunnel_lock(dev):
        if choice=='2':
            watch_check(dev)
        else:
            watch_config(dev,choice=='1')

def schedule_paths(dev):
    check(re.fullmatch(r'wg-usa(?:[2-9]|[1-9][0-9]|100)?',dev),'Invalid managed interface.')
    return tuple(UNITS/f'windscribe-restart-{dev}.{suffix}' for suffix in ('timer','service'))

def schedule_units(dev,spec):
    timer,service=schedule_paths(dev)
    if re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',spec):
        timing=f'OnCalendar=*-*-* {spec}:00'
        label='daily at '+spec+' (server time)'
    else:
        check(re.fullmatch(r'[1-9][0-9]{0,4}',spec) and int(spec)<=10080,
              'Enter 1 to 10080 whole minutes, or a valid 24-hour HH:MM.')
        timing=f'OnActiveSec={spec}min\nOnUnitInactiveSec={spec}min'
        label=f'every {spec} min'
    return (f"""# Windscribe manager schedule {spec}
[Unit]
Description=Restart {dev} {label}

[Timer]
{timing}
AccuracySec=1s
Persistent=false
Unit={service.name}

[Install]
WantedBy=timers.target
""",f"""[Unit]
Description=Restart active Windscribe interface {dev}

[Service]
Type=oneshot
ExecCondition=/usr/bin/python3 -I -c "import socket,sys; host=next(line.split('=',1)[1].strip().rsplit(':',1)[0] for line in open('/etc/wireguard/{dev}.conf') if line.strip().lower().startswith('endpoint')); socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)"
ExecStart=/usr/bin/flock -n -E 75 /run/windscribe-{dev}.lock /usr/bin/systemctl try-restart wg-quick@{dev}.service
SuccessExitStatus=75
TimeoutStartSec=3min
""")

def read_schedule(dev):
    pair=schedule_paths(dev)
    if not any(os.path.lexists(f) for f in pair):
        return None
    check(all(f.is_file() and not f.is_symlink() for f in pair),'Incomplete or linked schedule files.')
    bodies=tuple(f.read_text() for f in pair)
    spec=bodies[0].split('\n',1)[0].split(' ')[-1]
    check(bodies==schedule_units(dev,spec),'Custom restart units found. No changes made.')
    return spec

def describe_schedule(dev):
    try:
        spec=read_schedule(dev)
    except (OSError,ValueError,RuntimeError):
        return 'check unit files'
    if spec is None:
        return 'off'
    timer=schedule_paths(dev)[0].name
    state=cmd('systemctl','show','--property=ActiveState','--value',timer,optional=True)
    label='daily '+spec if ':' in spec else 'every '+spec+' min'
    return label+' ('+(state or 'unknown')+')'

def replace_unit(path,body,mode=0o644):
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',newline='\n',
                                     dir=path.parent,delete=False) as f:
        f.write(body)
    tmp=Path(f.name)
    try:
        tmp.chmod(mode)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)

def set_schedule(dev,spec):
    pair=schedule_paths(dev)
    timer=pair[0].name
    old=read_schedule(dev)
    if not old and not spec:
        print('Already off.')
        return
    if spec:
        check(Path('/usr/bin/flock').is_file(),'Install util-linux for flock.')
        managed(dev)
        bodies=schedule_units(dev,spec)
    if not old:
        for unit in pair:
            check(not cmd('systemctl','show','-p','FragmentPath','--value',unit.name,optional=True),
                  'A unit with that name already exists outside the manager.')
    was_enabled=old and cmd('systemctl','is-enabled',timer,optional=True)=='enabled'
    was_active=old and cmd('systemctl','is-active',timer,optional=True)=='active'
    try:
        if old:
            cmd('systemctl','disable','--now',timer)
        for i,path in enumerate(pair):
            if spec:
                replace_unit(path,bodies[i])
            else:
                path.unlink()
        cmd('systemctl','daemon-reload')
        if spec:
            cmd('systemctl','enable','--now',timer)
            cmd('systemctl','is-active','--quiet',timer)
            cmd('systemctl','is-enabled','--quiet',timer)
    except BaseException:
        print('Schedule change failed. Restoring previous timer settings.')
        cmd('systemctl','disable','--now',timer,optional=True)
        for i,path in enumerate(pair):
            if old:
                replace_unit(path,schedule_units(dev,old)[i])
            else:
                path.unlink(missing_ok=True)
        cmd('systemctl','daemon-reload')
        if was_enabled:
            cmd('systemctl','enable',timer)
        if was_active:
            cmd('systemctl','start',timer)
        raise
    print(dev,'restart schedule:',describe_schedule(dev))

def schedule_menu(dev):
    timer=schedule_paths(dev)[0].name
    def status():
        print(cmd('systemctl','list-timers','--all','--no-pager',timer,optional=True))
    print(dev,'restart schedule:',describe_schedule(dev))
    print('Server clock:',cmd('date','+%F %T %Z %z'))
    if read_schedule(dev):
        status()
    print('Restarts interrupt this tunnel. Stopped tunnels and unresolved endpoints are skipped.')
    print('1  Every N minutes\n2  Daily at HH:MM (server time)\n3  Disable schedule\n0  Back')
    choice=input('Option: ').strip()
    if choice=='0':
        return
    check(choice in ('1','2','3'),'Invalid option.')
    spec=None
    if choice=='1':
        spec=input('Minutes between restarts (1-10080): ').strip()
        check(re.fullmatch('[1-9][0-9]{0,4}',spec),'Enter a whole number of minutes.')
    if choice=='2':
        spec=input('Daily time (24-hour HH:MM): ').strip()
        check(':' in spec,'Expected HH:MM.')
    with tunnel_lock(dev):
        if spec:
            protect_dns(dev)
        set_schedule(dev,spec)
    if spec:
        status()

def tunnel_lock(dev):
    import fcntl
    lock=open('/run/windscribe-'+dev+'.lock','a')
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise RuntimeError('Another tunnel operation is in progress. Try again shortly.')
    return lock

def managed_names():
    return sorted((p.stem for p in WG.glob('wg-usa*.conf')
        if re.fullmatch(r'wg-usa(?:[2-9]|[1-9][0-9]|100)?',p.stem)
        and all(f.is_file() for f in paths(p.stem))),key=lambda d:int(d[6:] or 1))


def inventory():
    names=managed_names()
    print('\nManaged Windscribe tunnels')
    print(f'{"#":<4}{"Interface":<14}{"Tunnel":<11}{"Guard":<11}{"IPv4":<17}{"3x-ui tag":<21}{"Restart":<29}{"Watchdog":<21}Endpoint')
    for i,dev in enumerate(names,1):
        try:
            ip,endpoint=profile(paths(dev)[0])[:2]
        except (RuntimeError,OSError):
            ip,endpoint='?','Unreadable configuration'
        state,guard=[cmd('systemctl','show','--property=ActiveState','--value',svc,
                         optional=True) or '?' for svc in
                         ('wg-quick@'+dev+'.service',dev+'-killswitch.service')]
        print(f'{i:<4}{dev:<14}{state:<11}{guard:<11}{ip:<17}{outbound(dev,ip)["tag"]:<21}{describe_schedule(dev):<29}{watch_label(dev):<21}{endpoint}')
    if not names:
        print('No managed tunnels. Choose option 1 to install one.')
    other={p.stem for p in WG.glob('*.conf')}
    if shutil.which('wg'):
        other.update(cmd('wg','show','interfaces',optional=True).split())
    other.difference_update(names)
    if other:
        print('Other WireGuard profiles or interfaces (read-only):',', '.join(map(ascii,sorted(other))))
    return names

def select_tunnel():
    names=inventory()
    if not names:
        return None
    choice=input('Select tunnel number (0 cancels): ').strip()
    if choice=='0':
        return None
    check(choice in [str(i+1) for i in range(len(names))],'Invalid selection.')
    return names[int(choice)-1]

def matches_ip(p,ip):
    return re.search(r'(?im)^\s*Address\s*=[^\n#]*?(?<![\d.])'+re.escape(ip)+r'(?![\d.])',
                     p.read_text(errors='replace'))

DNS_LINE=re.compile(r'(?im)^[ \t]*dns[ \t]*=[^\n]*(?:\n|$)')

def protect_dns(dev):
    old,t,r=managed(dev,allow_dns=True)
    cfg,_,dep=paths(dev)
    raw=cfg.read_text()
    clean=DNS_LINE.sub('',raw)
    if clean!=raw:
        root=WG/'.windscribe-dns-backups'
        root.mkdir(mode=0o700,exist_ok=True)
        backup=root/(dev+'-'+secrets.token_hex(6)+'.bak')
        filesafe(backup,raw)
        replace_unit(cfg,clean,0o600)
        print(dev,'removed DNS directive. Private backup:',backup)
    target=render(old,dev,t,r)[2]
    if dep.read_text()!=target:
        previous=dep.read_text()
        replace_unit(dep,target)
        try:
            cmd('systemctl','daemon-reload')
        except BaseException:
            replace_unit(dep,previous)
            raise
        print(dev,'installed startup DNS protection.')
    if (dev,old[0]) in addresses() and shutil.which('resolvectl') and cmd(
            'systemctl','is-active','systemd-resolved.service',optional=True)=='active':
        # Only reset the selected managed link, never the main interface.
        servers=cmd('resolvectl','dns',dev,timeout=6).partition(':')[2].strip()
        domains=cmd('resolvectl','domain',dev,timeout=6).partition(':')[2].strip()
        if servers or domains:
            cmd('resolvectl','revert',dev,timeout=6)
            print(dev,'cleared its runtime resolver settings.')
            cmd('resolvectl','flush-caches',optional=True,timeout=6)
        cmd('resolvectl','default-route',dev,'no',timeout=6)
        for key in ('dns','domain'):
            value=cmd('resolvectl',key,dev,timeout=6).partition(':')[2].strip()
            check(not value,dev+' still has '+key+' settings. Check the network manager.')
    return old

def protect_existing():
    names=managed_names()
    if not names:
        return
    failed=[]
    for dev in names:
        try:
            with tunnel_lock(dev):
                protect_dns(dev)
        except (RuntimeError,OSError,sp.TimeoutExpired) as e:
            failed.append(dev)
            print(dev,'check failed:',str(e) if isinstance(e,RuntimeError) else type(e).__name__)
    if failed:
        print('DNS protection skipped for:',', '.join(failed))

def restart_now(dev):
    with tunnel_lock(dev):
        info=protect_dns(dev)
        ip,endpoint=info[:2]
        service='wg-quick@'+dev+'.service'
        host=endpoint.rsplit(':',1)[0]
        try:
            resolved=cmd('getent','ahostsv4',host,optional=True,timeout=8)
        except sp.TimeoutExpired:
            resolved=''
        check(resolved,'Endpoint DNS failed. '+dev+' was not restarted.')
        check(not any(d!=dev and a==ip for d,a in addresses()),'Duplicate IP. Restart cancelled.')
        if (dev,ip) not in addresses():
            check(dev not in {i['ifname'] for i in json.loads(cmd('ip','-j','link','show'))},
                  'Unexpected live interface. Restart cancelled.')
        else:
            check(cmd('wg','show',dev,'public-key')==cmd('wg','pubkey',data=info[2]+'\n'),
                  'WireGuard identity mismatch. Restart cancelled.')
        default=cmd('ip','-4','route','show','default')
        check(default,'Missing IPv4 default route.')
        normal=public()
        print('Restarting',dev,'only...')
        cmd('systemctl','restart',service,timeout=60)
        cmd('systemctl','is-active','--quiet',service)
        cmd('systemctl','is-active','--quiet',dev+'-killswitch.service')
        check(any('from '+ip+' ' in l and 'prohibit' in l for l in
                  cmd('ip','-4','rule','show').splitlines()),'Source guard missing after restart.')
        verify(dev,ip,normal,default)
        print(dev,'restart verified. Schedule unchanged.')

def managed(dev,allow_dns=False):
    cfg,unit,dep=paths(dev)
    check(all(f.is_file() and not f.is_symlink() for f in (cfg,unit,dep)) and
          not dep.parent.is_symlink(),'Unexpected managed file layout.')
    old=profile(cfg)
    n=int(dev[6:] or 1)-1
    check(0<=n<100,'Unknown tunnel number.')
    t,r=51888+n,10088+2*n
    current=cfg.read_text()
    if allow_dns:
        current=DNS_LINE.sub("",current)
    expected=render(old,dev,t,r)
    def lines(text):
        return [re.sub(r'\s*=\s*','=',l.strip(),count=1) for l in text.splitlines()
                if l.strip() and not l.strip().startswith(('#',';'))]
    check(lines(current)==lines(expected[0]),'Refusing to overwrite custom settings or hooks.')
    guardtext=unit.read_text()
    check(lines(dep.read_text()) in (lines(expected[2]),lines(expected[2].split("[Service]")[0])) and
          (lines(guardtext)==lines(expected[1]) or
           (f'priority {r+1} from {old[0]}/32 prohibit' in guardtext and
            'ExecStart=/bin/sh -ec ' in guardtext and 'ip -4 rule show' in guardtext)),
          'Unexpected guard or override. Existing files left intact.')
    return old,t,r

def remove_tunnel(dev):
    old,t,r=managed(dev,allow_dns=True)
    ip=old[0]
    cfg,unit,dep=paths(dev)
    tunnel='wg-quick@'+dev+'.service'
    guard=unit.name
    print(f'Remove {dev} ({ip}, {old[1]}) and its source protection?')
    print('First disable its 3x-ui routes and outbound. The panel will not be edited.')
    print('Private backups are retained. The other tunnels stay running.')
    if input('Type '+dev+' to confirm removal: ').strip()!=dev:
        print('Cancelled. No changes.')
        return
    with tunnel_lock(dev):
        finish_removal(dev,ip,t,r,cfg,unit,dep,tunnel,guard)

def finish_removal(dev,ip,t,r,cfg,unit,dep,tunnel,guard):
    scheduled=read_schedule(dev)
    pair=schedule_paths(dev) if scheduled else ()
    watch=watch_paths(dev) if watch_present(dev) else ()
    timers=pair[:1]+watch[:1]
    services=(guard,tunnel)+tuple(p.name for p in timers)
    def links():
        return {i['ifname'] for i in json.loads(cmd('ip','-j','link','show'))}
    def active(svc):
        state=cmd('systemctl','show','--property=ActiveState','--value',svc)
        check(state in ('active','inactive','failed'),'Wait for service transition to finish.')
        return state=='active'
    running=[s for s in services if active(s)]
    enabled=[s for s in services if cmd('systemctl','is-enabled',s,optional=True)=='enabled']
    if dev in links():
        check(tunnel in running and (dev,ip) in addresses() and
              cmd('wg','show',dev,'public-key')==cmd('wg','pubkey',data=old[2]+'\n'),
              'Live interface differs from this managed profile. Nothing removed.')
    check(not any(d!=dev and a==ip for d,a in addresses()),'Tunnel address is shared. Nothing removed.')
    root=WG/'.windscribe-removed'
    root.mkdir(mode=0o700,exist_ok=True)
    backup=Path(tempfile.mkdtemp(prefix=dev+'-',dir=root))
    files=(cfg,unit,dep)+pair+watch
    for f in files:
        filesafe(backup/f.name,f.read_text())
    print('Private backup:',backup)
    history=backup_dir(dev)
    moved=False
    try:
        for timer in timers:
            cmd('systemctl','stop',timer.name)
        cmd('systemctl','stop',tunnel,timeout=60)
        check(dev not in links(),'Interface still exists. Keeping protection.')
        cmd('systemctl','stop',guard)
        rules=cmd('ip','-4','rule','show').splitlines()
        check(not any(l.split(':')[0] in (str(r),str(r+1)) and 'from '+ip+' ' in l
                      for l in rules),'Routing rules still present. Inspect before removing.')
        if enabled:
            cmd('systemctl','disable',*enabled)
        if history.exists():
            history.rename(backup/'history')
            moved=True
        for f in files:
            f.unlink()
        if not any(dep.parent.iterdir()):
            dep.parent.rmdir()
        cmd('systemctl','daemon-reload')
    except BaseException:
        print('Removal failed. Restoring selected tunnel from',backup)
        dep.parent.mkdir(mode=0o755,exist_ok=True)
        for f in files:
            if not f.exists():
                filesafe(f,(backup/f.name).read_text(),0o600 if f==cfg or f.suffix=='.py' else 0o644)
        if moved:
            (backup/'history').rename(history)
        cmd('systemctl','daemon-reload')
        if enabled:
            cmd('systemctl','enable',*enabled)
        for svc in running:
            cmd('systemctl','start',svc,timeout=60)
        raise
    if watch:
        watch_state(dev).unlink(missing_ok=True)
    print(dev,'removed. To reinstall, choose option 1 and supply',backup/cfg.name)

def switch(dev,src):
    old,t,r=managed(dev)
    cfg,unit,dep=paths(dev)
    info=profile(src)
    ip=info[0]
    for svc in (dev+'-killswitch.service','wg-quick@'+dev+'.service'):
        cmd('systemctl','is-active','--quiet',svc)
        cmd('systemctl','is-enabled','--quiet',svc)
    active=addresses()
    check((dev,old[0]) in active,'Active IP differs from the saved tunnel.')
    check(not any(d!=dev and a==ip for d,a in active),'Duplicate IP on another active interface.')
    check(not any(p!=cfg and p.resolve()!=src and matches_ip(p,ip) for p in WG.glob('*.conf')),
          'IP already used in another saved profile.')
    rules=cmd('ip','-4','rule','show')
    check(any(l.startswith(str(r+1)+':') and 'from '+old[0]+' ' in l and 'prohibit' in l
              for l in rules.splitlines()),'Existing source protection is missing.')
    if ip!=old[0]:
        check(not re.search(r'(?<![\d.])'+re.escape(ip)+r'(?![\d.])',rules),
              'New IP already referenced by a policy rule.')
    own=cmd('wg','pubkey',data=info[2]+'\n')
    check(cmd('wg','show',dev,'public-key')==cmd('wg','pubkey',data=old[2]+'\n')
          and cmd('wg','show',dev,'peers')==old[3],'Live peer or identity differs from disk.')
    for name in cmd('wg','show','interfaces').split():
        if name!=dev:
            check(cmd('wg','show',name,'public-key')!=own,'Keypair already active on '+name)
    default=cmd('ip','-4','route','show','default')
    check(default,'No existing default route.')
    normal=public()
    if old==info:
        print('Already using that profile. No changes.')
        verify(dev,ip,normal,default)
        show(dev,ip,True)
        return
    print(f'{dev}: {old[1]} ({old[0]}) -> {info[1]} ({ip})')
    print('Only this tunnel will restart. Existing connections through it may drop.')
    if ip!=old[0]:
        print('After success update sendThrough in the existing 3x-ui outbound.')
    with tunnel_lock(dev):
        install(info,(dev,t,r),normal,default,old)

def backup_dir(dev):
    return WG/'.windscribe-backups'/dev

def switch_backup(dev,folder,old,info,t,r):
    cfg,unit,dep=paths(dev)
    root=backup_dir(dev)
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    backup=Path(tempfile.mkdtemp(prefix='saved-',dir=root))
    for f in (cfg,unit):
        filesafe(backup/f.name,f.read_text())
    print('Private backup:',backup)
    for f,body in zip((cfg,unit),render(info,dev,t,r)):
        filesafe(folder/f.name,body)
    guard=unit.name
    tunnel='wg-quick@'+dev+'.service'
    filesafe(folder/'rollback',f"""#!/bin/sh
set -eu
test -e {folder}/committed && exit 0
test -e {folder}/switching || exit 0
systemctl stop {tunnel} || :
if ip link show {dev} >/dev/null 2>&1; then
    echo 'Could not stop tunnel. Preserved protection and backup.' >&2
    exit 1
fi
systemctl stop {guard} || :
ip -4 rule del priority {r} from {info[0]}/32 lookup {t} 2>/dev/null || :
ip -4 rule del priority {r+1} from {info[0]}/32 prohibit 2>/dev/null || :
install -m 600 {backup}/{cfg.name} {cfg}
install -m 644 {backup}/{unit.name} {unit}
systemctl daemon-reload
systemctl start {guard}
systemctl start {tunnel}
systemctl is-active --quiet {tunnel}
touch {folder}/committed
""")

def install(info,slot,normal,default,old=None):
    dev,t,r=slot
    ip=info[0]
    guard=dev+'-killswitch.service'
    tunnel='wg-quick@'+dev+'.service'
    cfg,unit,dep=paths(dev)
    print(f'Configuring {dev} with table {t} and priorities {r}/{r+1}.')
    WG.mkdir(mode=0o700,exist_ok=True)
    job='windscribe-rollback-'+secrets.token_hex(6)
    folder=Path(tempfile.mkdtemp(prefix=job+'-',dir='/run'))
    undo=folder/'rollback'
    # All substitutions are fixed paths or validated addresses, integers and generated names.
    if old:
        switch_backup(dev,folder,old,info,t,r)
    else:
        filesafe(undo,f"""#!/bin/sh
set -u
test -e {folder}/committed && exit 0
systemctl disable --now {tunnel} >/dev/null 2>&1 || :
if ip link show {dev} >/dev/null 2>&1; then
    echo 'Tunnel still active. Keeping protection and files.' >&2
    exit 1
fi
ip -4 rule del priority {r} from {ip}/32 lookup {t} 2>/dev/null || :
systemctl disable --now {guard} >/dev/null 2>&1 || :
ip -4 rule del priority {r+1} from {ip}/32 prohibit 2>/dev/null || :
rm -f -- {cfg} {dep} {unit}
rmdir {dep.parent} 2>/dev/null || :
systemctl daemon-reload
""")
    cmd('systemd-run','--unit='+job,'--on-active=6min','--timer-property=AccuracySec=1s',
        '/bin/sh',str(undo))
    cmd('systemctl','is-active','--quiet',job+'.timer')
    def cancel():
        cmd('systemctl','stop',job+'.timer',optional=True)
    def expired(*_):
        raise RuntimeError('Setup interrupted or timed out.')
    for sig in (signal.SIGALRM,signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,expired)
    signal.alarm(220)
    try:
        if old:
            (folder/'switching').touch()
            cmd('systemctl','stop',tunnel)
            cmd('systemctl','stop',guard)
            for p,mode in ((cfg,'600'),(unit,'644')):
                cmd('install','-m',mode,str(folder/p.name),str(p))
        else:
            dep.parent.mkdir(mode=0o755)
            for p,body in zip((cfg,unit,dep),render(info,dev,t,r)):
                filesafe(p,body,0o600 if p==cfg else 0o644)
        cmd('systemctl','daemon-reload')
        cmd('systemctl','start',guard)
        cmd('systemctl','start',tunnel,timeout=50)
        print('Checking tunnel handshake and source-specific routing...')
        verify(dev,ip,normal,default)
        print('Testing the IPv4 source guard with the dedicated route withdrawn...')
        route=['default','dev',dev,'table',str(t)]
        cmd('ip','-4','route','del',*route)
        try:
            test=sp.run(['ip','-4','route','get','1.1.1.1','from',ip],text=True,
                        capture_output=True,timeout=5)
            check(test.returncode!=0 and 'Permission denied' in test.stderr,
                  'Source guard did not return Permission denied.')
            check(cmd('ip','-4','route','show','default')==default,'Default route changed.')
        finally:
            cmd('ip','-4','route','replace',*route)
        verify(dev,ip,normal,default)
        cmd('systemctl','enable',guard,tunnel)
        for svc in (guard,tunnel):
            cmd('systemctl','is-enabled','--quiet',svc)
            cmd('systemctl','is-active','--quiet',svc)
        (folder/'committed').touch()
    except BaseException:
        signal.alarm(0)
        print('Restoring previous tunnel...' if old else 'Rolling back new tunnel. Packages retained.')
        cmd('/bin/sh',str(undo),timeout=100)
        cancel()
        if old:
            print('Previous configuration restored and service started.')
            for p in (cfg,unit):
                (folder/p.name).unlink(missing_ok=True)
        raise
    signal.alarm(0)
    cancel()
    print('Tunnel and IPv4 source protection are active and enabled at boot.')
    if old:
        for p in (cfg,unit):
            (folder/p.name).unlink(missing_ok=True)
        if old[0]!=ip:
            print(f'Update 3x-ui sendThrough from {old[0]} to {ip} before using this tunnel.')
        else:
            print('Tunnel IP unchanged. No 3x-ui address update needed.')
    show(dev,ip,bool(old))

def tunnel_actions():
    while True:
        dev=select_tunnel()
        if dev is None:
            return
        while True:
            print(f'\nSelected tunnel: {dev}')
            print('1  Restart now\n2  Schedule restart\n3  Show 3x-ui JSON\n4  Watchdog and automatic recovery\n0  Back to tunnel list')
            choice=input('Action: ').strip()
            if choice=='0':
                break
            if choice=='1':
                restart_now(dev)
            elif choice=='2':
                schedule_menu(dev)
            elif choice=='3':
                show(dev,profile(paths(dev)[0])[0],True)
            elif choice=='4':
                watch_menu(dev)
            else:
                print('Choose 1, 2, 3, 4 or 0.')

def main_menu():
    while True:
        print('\n1  Add a new tunnel (first or additional)\n2  Switch config on an existing tunnel\n'
              '3  Restore the previous profile\n5  List and manage tunnels\n6  Remove one tunnel\n0  Exit')
        action=input('Option: ').strip()
        if action=='5':
            tunnel_actions()
        elif action in ('0','1','2','3','6'):
            return action
        else:
            print('For restart, scheduling or JSON, choose option 5.')

def main():
    import fcntl
    check(sys.platform=='linux' and os.geteuid()==0,'Run with sudo on the Ubuntu VPS.')
    check(Path('/run/systemd/system').is_dir(),'Requires a systemd host.')
    if len(sys.argv)==3 and sys.argv[1]=='--watch':
        dev=sys.argv[2]
        check(dev in managed_names(),'Unknown managed interface.')
        with tunnel_lock(dev):
            if watch_present(dev):
                watch_check(dev,automatic=True)
        return
    lock=open('/run/windscribe-native-install.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    protect_existing()
    if len(sys.argv)==1:
        action=main_menu()
        if action=='0':
            return
        if action!='1':
            dev=select_tunnel()
            if dev is None:
                return
            if action in ('2','3'):
                with tunnel_lock(dev):
                    protect_dns(dev)
            if action=='6':
                remove_tunnel(dev)
                return
            if action=='3':
                backups=list(backup_dir(dev).glob('saved-*/'+dev+'.conf'))
                check(backups,'No previous profile found.')
                active=profile(paths(dev)[0])
                for b in sorted(backups,key=lambda f:f.stat().st_mtime_ns,reverse=True):
                    if profile(b)!=active:
                        switch(dev,b)
                        return
                raise RuntimeError('No different backup found.')
            switch(dev,source(input('Replacement .conf file or directory containing one .conf: ')))
            return
        if inventory():
            print('Adding a separate tunnel. Use a unique Windscribe keypair and IPv4 address.')
        path=input('New Windscribe .conf file or directory containing one .conf (0 cancels): ')
        if path.strip()=='0':
            return
    else:
        check(len(sys.argv)==2,'Run without arguments for the menu, or supply one install path.')
        path=sys.argv[1]
    src=source(path)
    info=profile(src)
    ip=info[0]
    print('Profile OK. IPv4:',ip,' Endpoint:',info[1])
    print('Ignoring imported DNS, IPv6, scripts and routing instructions. Source file unchanged.')
    owners=[dev for dev,addr in addresses() if addr==ip]
    saved=[]
    for p in WG.glob('*.conf'):
        if p.resolve()==src and not owners and not re.fullmatch(r'wg-usa[0-9]*\.conf',p.name):
            continue
        if re.search(r'(?im)^\s*Address\s*=[^\n#]*?(?<![\d.])'+re.escape(ip)+r'(?![\d.])',
                     p.read_text(errors='replace')):
            saved.append(p)
    default=cmd('ip','-4','route','show','default')
    check(default,'No existing IPv4 default route.')
    if owners:
        dev=owners[0]
        check(len(owners)==1 and re.fullmatch('wg-usa(?:[0-9]+)?',dev)
              and saved==[WG/(dev+'.conf')] and profile(saved[0])==info,
              'Duplicate IP on '+', '.join(owners)+'. Use a new Windscribe keypair and unique IP.')
        print('Matching active installation found. Read-only verification only.')
        check(cmd('wg','pubkey',data=info[2]+'\n')==cmd('wg','show',dev,'public-key')
              and cmd('wg','show',dev,'peers')==info[3],'Live WireGuard identity differs.')
        for svc in (dev+'-killswitch.service','wg-quick@'+dev+'.service'):
            cmd('systemctl','is-active','--quiet',svc)
            cmd('systemctl','is-enabled','--quiet',svc)
        check(any('from '+ip+' ' in l and 'prohibit' in l for l in cmd('ip','-4','rule','show').splitlines()),
              'Missing IPv4 guard rule.')
        verify(dev,ip,public(),default)
        show(dev,ip,True)
        return
    check(not saved,'IP already in a saved configuration: '+', '.join(map(str,saved)))
    check(not re.search(r'(?<![\d.])'+re.escape(ip)+r'(?![\d.])',cmd('ip','-4','rule','show')),
          'An existing routing rule references this IP.')
    slot=newslot()
    dev,table,priority=slot
    print(f'New interface: {dev}   3x-ui tag: {outbound(dev,ip)["tag"]}')
    print(f'Routing table: {table}   Source rule: {priority}   Guard: {priority+1}')
    missing=[pkg for pkg,bins in [('wireguard-tools',['wg','wg-quick']),('curl',['curl'])]
             if any(not shutil.which(b) for b in bins)]
    if missing:
        print('Installing missing packages:',', '.join(missing))
        cmd('apt-get','update',timeout=240)
        cmd('apt-get','install','-y','--no-remove','--no-install-recommends',*missing,timeout=240)
    check(Path('/usr/sbin/ip').exists(),'Missing /usr/sbin/ip.')
    own=cmd('wg','pubkey',data=info[2]+'\n')
    for name in cmd('wg','show','interfaces').split():
        check(cmd('wg','show',name,'public-key')!=own,'Keypair already active on '+name)
    normal=public()
    check(default==cmd('ip','-4','route','show','default') and slot==newslot()
          and not any(a==ip for _,a in addresses()),
          'Network changed during preflight. Run again.')
    install(info,slot,normal,default)

if __name__=='__main__':
    try:
        main()
    except RuntimeError as err:
        sys.exit('Stopped. '+str(err))
    except (Exception,KeyboardInterrupt) as err:
        sys.exit('Stopped. '+type(err).__name__+' during setup. Check permissions and service logs locally.')
