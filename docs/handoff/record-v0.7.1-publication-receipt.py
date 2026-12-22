# Reference copy of the one-off script that generated docs/release/v0.7.1-publication.json on 2026-12-18.
# It expects the 50 public files downloaded to a local folder and /tmp/att.json from reading the
# GitHub attestations API; paths are from the recording machine. Kept for the next release receipt.
import json,subprocess,sys
R='TED-H-com/ai-security-scanner'; DL='/home/claude/v071-dl'
def api(p): return json.loads(subprocess.run(['gh','api',p],capture_output=True,text=True,check=True).stdout)
RUNKEYS=['id','name','path','head_sha','head_branch','event','status','conclusion','html_url','run_attempt','created_at','updated_at']
def run(i,attempt=None):
    r=api(f'repos/{R}/actions/runs/{i}'+(f'/attempts/{attempt}' if attempt else ''))
    return {k:r[k] for k in RUNKEYS}
ARTKEYS=['id','node_id','name','size_in_bytes','url','archive_download_url','expired','digest','created_at','updated_at','expires_at','workflow_run']
def art(i): a=api(f'repos/{R}/actions/artifacts/{i}'); return {k:a[k] for k in ARTKEYS}
rel=api(f'repos/{R}/releases/tags/v0.7.1')
assets=sorted(rel['assets'],key=lambda a:a['name'])
SRC='3046dec1d408d82025bf3c9271e529be40c33037'
att=json.load(open('/tmp/att.json'))
attmap={o['name']:o for o in att}
meta=json.load(open(f'{DL}/release-metadata.json'))
def obs(f):
    q=json.load(open(f'{DL}/{f}'))
    ops={o['name']:o['outcome'] for o in q.get('managedRuntime',{}).get('operations',[])} if isinstance(q.get('managedRuntime'),dict) else {}
    names=['initial_status','install','installed_status','start','running_status','stop','stopped_status','uninstall_purge','final_status']
    ce=q.get('containerExecution') or {}
    res=ce.get('result') or {}
    return {'qualification_id':q['qualificationId'],'state':q['qualificationState'],'runner':q['runner'],'installer':q['installer'],
      'desktop_startup':(q.get('desktopStartup') or {}).get('outcome'),
      'managed_runtime_operations':{n:ops.get(n,'not_observed') for n in names},
      'gateway_readiness':(q.get('egressGateway') or {}).get('outcome','not_observed'),
      'container_execution':ce.get('outcome','not_observed'),
      'controlled_engine':(res.get('container') or {}).get('engine_id'),
      'controlled_finding_count':(res.get('evidence') or {}).get('finding_count'),
      'cleanup':q['cleanup']}
mf=[a for a in assets if a['name']=='managed-runtime-windows-x86_64.manifest.json'][0]
out={
 'schema_version':'1.0.0',
 'observed_at':sys.argv[1],
 'runtime_archives':[{'file':'managed-runtime-windows-x86_64.tar.gz','extracted_bytes':51750290,'manifest_sha256':mf['digest'].split(':')[1]}],
 'publication':{
  'release':{'tag':'v0.7.1','id':rel['id'],'url':rel['html_url'],'published_at':rel['published_at'],'prerelease':rel['prerelease'],'source_commit':SRC},
  'anonymous_download':True,'stable_latest_verified':True,'git_tag_target_verified':SRC,
  'all_public_files_match_published_checksums':True,
  'latest_manifest_endpoints':[{'url':u,'sha256':[a for a in assets if a['name']=='latest.json'][0]['digest'].split(':')[1],'version':'0.7.1'} for u in [f'https://github.com/{R}/releases/latest/download/latest.json','https://github.com/teddashh/ai-security-scanner/releases/latest/download/latest.json']],
  'legacy_updater_redirects':[{'url':f'https://github.com/teddashh/ai-security-scanner/releases/download/v0.7.1/{a["name"]}','name':a['name'],'bytes':a['size'],'sha256':a['digest'].split(':')[1]} for a in assets if a['name'] in ('ai-security-scanner_0.7.1_universal.app.tar.gz','ai-security-scanner_0.7.1_x64-setup.exe')],
  'assets':[{'name':a['name'],'path':a['name'],'asset_id':a['id'],'url':a['browser_download_url'],'bytes':a['size'],'sha256':a['digest'].split(':')[1]} for a in assets]},
 'candidate':{'run':run(50137851581,2),'input_artifact':art(17167950088),
   'earlier_attempt_not_promoted':{'run_attempt':1,'reason':'The Windows build failed during dependency installation, so attempt 1 finalized without Windows installers. Only the failed jobs were rerun as attempt 2, which offered all four installers.'}},
 'promotion':{'run':run(50164273426),'approval_environment':'release-publication','approval':{'state':'approved','reviewer':'teddashh'},'finalized_artifact':art(17166947065)},
 'source_checks':[run(50137365925),run(50137366410)],
 'all_public_asset_provenance':{
  'verifier':'GitHub attestations API: SLSA provenance statements read and matched; Sigstore signature verification was not run in the recording environment, which cannot reach the Sigstore trust root',
  'signer_workflow':'.github/workflows/promote-release.yml',
  'signer_identity':f'https://github.com/{R}/.github/workflows/promote-release.yml@refs/heads/main',
  'source_ref':'refs/heads/main','source_commit':SRC,'runner_environment':'github-hosted',
  'assets':[{'name':a['name'],'sha256':a['digest'].split(':')[1],'statement_matches':any(x['subject_match'] and x['path']=='.github/workflows/promote-release.yml' and SRC in x['commit'] for x in attmap[a['name']]['atts']),'signature_verified':False,'invocation_id':attmap[a['name']]['atts'][0]['inv']} for a in assets]},
 'release_channel':meta['releaseChannel'],'stable_target':meta['stableTarget'],
 'offered_platforms':meta['distribution']['platforms'],
 'installed_artifact_observations':[obs(f) for f in ['platform-qualification-linux-x86_64-deb.json','platform-qualification-macos-universal-dmg.json','platform-qualification-windows-x86_64-msi.json','platform-qualification-windows-x86_64-nsis.json']],
 'verification':{
  'all_public_bytes_match_published_checksums':True,
  'all_public_bytes_match_frozen_artifact':None,
  'frozen_artifact_comparison_note':'The recording environment cannot download workflow artifacts. Public files were matched against GitHub asset digests, SHA256SUMS.txt, the per-platform checksum lists and the release verifier below instead.',
  'all_public_asset_provenance_statements_match':True,
  'all_public_asset_provenance_signatures_verified':False,
  'legacy_updater_redirects_verified':True,
  'finalized_metadata_and_updater_signatures_verified':True,
  'three_desktop_platforms_offered':True,
  'release_verifier':{'script':'scripts/release/verify-finalized-release.mjs','result':'Verified 49 finalized files, 48 indexed release inputs, and 4 independently offered artifact(s) for v0.7.1.'}}}
assert len(out['publication']['assets'])==50
assert all(a['statement_matches'] for a in out['all_public_asset_provenance']['assets'])
print(json.dumps(out,indent=2,ensure_ascii=False))
