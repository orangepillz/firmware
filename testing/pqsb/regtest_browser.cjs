/* actual watch UI canvas -> Q frames, native Q pixels -> camera UI. */
const {chromium}=require('playwright');
const fs=require('node:fs'),assert=require('node:assert/strict');
(async()=>{
 const config=JSON.parse(fs.readFileSync(0,'utf8'));
 const browser=await chromium.launch({headless:true,
  executablePath:process.env.CHROME_BIN||(process.platform==='darwin'?'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome':undefined),
  args:config.video?['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream',`--use-file-for-fake-video-capture=${config.video}`]:[]});
 const errors=[];
 try{
  const page=await browser.newPage({viewport:{width:1280,height:1000}});
  page.on('pageerror',error=>errors.push(error.message));
  await page.addInitScript(()=>{
   window.observedStreams=[];
   if(navigator.mediaDevices){const original=navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
    navigator.mediaDevices.getUserMedia=async options=>{const stream=await original(options);window.observedStreams.push(stream);return stream;};}
  });
  const walletList=page.waitForResponse(r=>r.url().endsWith('/api/watch/wallets'));
  await page.goto(config.url);
  const initialWallets=await (await walletList).json();
  let result;
  if(config.mode==='import'){
   if(initialWallets.wallets.length)await page.locator('#add-wallet').click();
   await page.locator('#setup-connect').click();
   await page.locator('#label').fill(config.label);
   const reply=page.waitForResponse(r=>r.url().endsWith('/api/watch/import')&&r.request().method()==='POST',{timeout:120000});
   await page.locator('#import-qr').click();
   const response=await reply;assert.equal(response.status(),200,await response.text());result=await response.json();
  }else{
   await page.waitForFunction(wid=>document.getElementById('identity').textContent.includes(wid),config.wallet_id);
   if(config.mode==='prepare'){
    await page.locator('#spend-input').selectOption(config.outpoint);
    await page.locator('#recipient').fill(config.recipient);
    await page.locator('#amount').fill(String(config.amount));await page.locator('#fee').fill(String(config.fee));
    await page.locator('#with-change').check();
    const reply=page.waitForResponse(r=>r.url().endsWith('/api/watch/payment/prepare')&&r.request().method()==='POST');
    await page.locator('#prepare-payment').click();const response=await reply;
    assert.equal(response.status(),200,await response.text());result={record:await response.json()};
    await page.locator('#request-qr').click();await page.locator('#qr-display canvas').waitFor();
    result.transfer=await page.evaluate(async()=>{
     const {BBQrCollector}=await import('/transport.js');
     const {default:QrScanner}=await import('/vendor/qr-scanner.min.js');
     const {createWorker}=await import('/vendor/qr-scanner-worker.min.js');
     const worker=createWorker(),collector=new BBQrCollector(['P']),frames=[],seen=new Set(),until=Date.now()+120000;
     try{while(Date.now()<until){
      const decoded=await QrScanner.scanImage(document.querySelector('#qr-display canvas'),{qrEngine:worker,returnDetailedScanResult:true});
      if(!seen.has(decoded.data)){seen.add(decoded.data);frames.push(decoded.data);}
      const value=collector.add(decoded.data);
      if(value.complete)return {frames,hex:Array.from(value.bytes,b=>b.toString(16).padStart(2,'0')).join('')};
      await new Promise(resolve=>setTimeout(resolve,40));
     }throw Error('Actual browser QR canvas did not complete');}finally{worker.terminate();}
    });
   }else if(config.mode==='result'){
    assert.equal(await page.locator('#requests button').count(),1);
    await page.locator('#requests button').click();
    assert((await page.locator('#request-title').innerText()).includes(config.request_id));
    const reply=page.waitForResponse(r=>r.url().endsWith('/api/watch/request/result')&&r.request().method()==='POST',{timeout:120000});
    await page.locator('#request-scan').click();const response=await reply;
    assert.equal(response.status(),200,await response.text());result=await response.json();
    assert(result.verified);await page.waitForFunction(()=>document.getElementById('request-state').textContent.includes('consensus verified'));
   }else throw Error('Unknown browser bridge mode');
  }
  if(config.video){
   await page.waitForFunction(()=>window.observedStreams.length>0&&window.observedStreams.every(s=>s.getTracks().every(t=>t.readyState==='ended')));
   assert(await page.locator('#camera-panel').isHidden());
  }
  assert.deepEqual(errors,[]);process.stdout.write(JSON.stringify(result));
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
