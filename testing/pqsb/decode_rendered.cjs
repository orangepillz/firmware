/* Decode actual Q native-rendered pixels with the companion's pinned QR worker. */
const fs=require('node:fs/promises'),path=require('node:path'),http=require('node:http');
const {chromium}=require('playwright');
(async()=>{
 const [assetsArg,folderArg]=process.argv.slice(2);
 if(!assetsArg||!folderArg)throw Error('Usage: decode_rendered.cjs COMPANION_ASSETS PNG_FOLDER');
 const assets=path.resolve(assetsArg),folder=path.resolve(folderArg);
 const names=(await fs.readdir(folder)).filter(n=>/^\d+\.png$/.test(n)).sort();
 if(!names.length)throw Error('No rendered Q frames');
 const server=http.createServer(async(req,res)=>{
  try{
   const name=new URL(req.url,'http://localhost').pathname;
   if(name==='/'){res.setHeader('Content-Type','text/html');res.end('<html><body></body></html>');return;}
   let file;
   if(/^\/vendor\/qr-scanner(?:-worker(?:-code)?)?(?:\.min)?\.js$/.test(name)){
    file=path.join(assets,name);res.setHeader('Content-Type','text/javascript');
   }else if(/^\/\d+\.png$/.test(name)&&names.includes(name.slice(1))){
    file=path.join(folder,name);res.setHeader('Content-Type','image/png');
   }else{res.writeHead(404);res.end();return;}
   res.end(await fs.readFile(file));
  }catch(e){res.writeHead(500);res.end(String(e));}
 });
 let browser;
 try{
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||(process.platform==='darwin'?'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome':undefined)});
  const page=await browser.newPage();await page.goto(`http://127.0.0.1:${server.address().port}`);
  const frames=await page.evaluate(async names=>{
   const {default:Scanner}=await import('/vendor/qr-scanner.min.js');
   const {createWorker}=await import('/vendor/qr-scanner-worker.min.js');
   const worker=createWorker(),frames=[];
   try{for(const name of names){const result=await Scanner.scanImage('/'+name,{qrEngine:worker,returnDetailedScanResult:true});frames.push(result.data);}}
   finally{worker.terminate();}
   return frames;
  },names);
  process.stdout.write(JSON.stringify(frames));
 }finally{if(browser)await browser.close();await new Promise(resolve=>server.close(resolve));}
})().catch(e=>{console.error(e);process.exitCode=1;});
