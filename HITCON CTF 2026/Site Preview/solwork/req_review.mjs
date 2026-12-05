import puppeteer from 'puppeteer-core';
const id = process.argv[2];
const b = await puppeteer.launch({executablePath:'/usr/sbin/chromium', headless:'new', args:['--no-sandbox','--disable-dev-shm-usage']});
const p = await b.newPage();
p.on('console',m=>console.log('PAGE:',m.text()));
await p.goto(`http://localhost:13000/preview/${id}`,{waitUntil:'networkidle2'});
// click Request Review button (sp-button). Use evaluate to find & click.
const clicked = await p.evaluate(()=>{
  const btns=[...document.querySelectorAll('sp-button')];
  const t=btns.find(x=>/Request Review|Retry Review/i.test(x.textContent));
  if(t){t.click();return t.textContent;}
  return 'NOBUTTON:'+btns.map(x=>x.textContent).join('|');
});
console.log('clicked:',clicked);
await new Promise(r=>setTimeout(r,8000));
const body = await p.evaluate(()=>document.querySelector('main')?.innerText);
console.log('MAIN TEXT AFTER:\n',body);
await b.close();
