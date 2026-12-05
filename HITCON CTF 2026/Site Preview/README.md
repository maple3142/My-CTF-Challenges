# wp-admin

* Category: Web
* Score: 207/500
* Solves: 58

## Description

A simple website to submit your website and get a preview widget of it!

Instancer: https://sitepreview.chal.hitconctf.com/

This is a blackbox challenge, no attachments are provided.

## Overview

A blackbox Next.js web application is provided, isolated by teams, the objective is to find a way to achieve RCE on the target to get the flag.

## Solution

1. Exploit the frontend's insufficient postMessage source check to forge the metadata in the preview page
2. Achieve XSS by constructing special data structure required by lit-html then get the admin bot's token stored in the cookie (role: `reviewer`)
3. As a reviewer, let the service screenshot `file:` urls to read local files, including Next.js's encryption key, jwt private key and the application source code
4. Use the jwt secret key to authenticate as `operator` role the access settings related actions
5. Use the Next.js encryption to modify the captured variables in the server action closure to perform prototype pollution
6. Find PP-gadget in puppeteer to achieve RCE

### XSS

In the preview viewer component you can see its `message` event handler only check `event.source === rendererIframe.contentWindow`, which is not sufficient even if the CSP require `frame-src 'self'`. Because you can set the iframe's `location.href` to `about:blank` without violating CSP and you still have dom access to that page to forge the postMessage payload.

```ts
function receive(event: MessageEvent) {
    if (event.source !== renderer.current?.contentWindow) return
    const data: RenderEmbedPayload = event.data
    if (data.type === 'render-embed:resize' && typeof data.height === 'number')
        setHeight(Math.max(280, Math.ceil(data.height)))
    if (data.type === 'render-embed:metadata') setMetadata(data.metadata)
}
window.addEventListener('message', receive)
```

Then the metadata is passed in to `sp-card` lit-html component:

```jsx
<sp-card
    className="panel"
    role="figure"
    aria-label="Snapshot"
    heading={'Embed Snapshot preview'}
    subheading={metadata ? metadata.hostname : undefined}
>
    {/* omitted */}
</sp-card>
```

Note that lit-html's internal data structure does not require any special `Symbol` but instead [check the ability to have circular property on an array itself](https://github.com/lit/lit/blob/b17fb14470c69a68205c10b69451883da07f4dde/packages/lit-html/src/directives/unsafe-html.ts#L50-L63). So the following does result in HTML injection in lit:

```js
const ar = [`<h1>hello</h1>`]
ar.raw = ar
const obj = {'_$litType$': 1, strings: ar, values: []}
const out = html`<p>Hello ${obj}</p>`  // xss
```

And such object is a [structured-cloneable object](https://developer.mozilla.org/en-US/docs/Web/API/Window/structuredClone) so it does work when passing through `postMessage` so you can get XSS on the admin bot.

### File read

Once you have the reviewer role token from the bot you can now access `POST /api/snapshot`, and it is easy to see it does not check the url protocol in any form before launching puppeteer to screenshot. So it is easy to read the application source code and the Next.js encryption key.

A slightly tricky thing is: How to read the RSA-8192 private key that does not fit into a one screenshot, and it have so many base64 characters to OCR?

The answer to the first is simple: Use the [scroll to text fragments](https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Fragment/Text_fragments)

As for the second, either some off-the-shelf high quality OCR with some correction afterward might work (I have not confirmed if this work), or some custom fine tuned OCR for it could work. For example, my intended solution is to fine-tuned a tesseract model for that and it indeed possible to achieve 100% accuracy on this.

I think it may also be possible to use the property of RSA to fix some base64 OCR errors, something similar to what [CryptoHack did before](https://blog.cryptohack.org/twitter-secrets).

### Get Shell

Now using the jwt secret you can access the [settings server actions](./src/web/src/app/settings/page.tsx), which capture the dotted setting path in a closure. So you can use the Next.js encryption key to forge the encrypted closure data passed to the action to modify the dotted setting path to, achieving prototype pollution:

```ts
function walk(path: string[]): Record<string, unknown> {
	let target = captureSettings as unknown as Record<string, unknown>
	for (const key of path.slice(0, -1)) target = target[key] as Record<string, unknown>
	return target
}

function setSetting(path: string[], value: unknown) {
	walk(path)[path[path.length - 1]] = value
}

const rows = capturePaths.map(path => {
    const settingPath: string = path

    async function updateSetting(value: unknown): Promise<UpdateSettingState> {
        'use server'

        if ((await getTokenRole()) !== 'operator') return { status: 'denied', output: 'Operator JWT required.' }
        setSetting(settingPath.split('.'), value)
        return { status: 'success', output: `${settingPath} is now ${String(getSetting(settingPath.split('.')))}.` }
    }

    return { path, value: String(getSetting(path.split('.'))), action: updateSetting }
})
```

The intended PP-gadget is the `puppeteer.launch()` called by `POST /api/snapshot`, which allow polluting the environment variable used to launch Chromium. In alpine, `CHROMIUM_USER_FLAGS` can also supply additional arguments to the `chromium` executable. So now there are many ways to achieve RCE from this:

* Chromium file download + `LD_PRELOAD`
* `--*-cmd-prefix=node` + `NODE_OPTIONS=--import=data:text/javascript;base64,...`
* `--*-cmd-prefix=sh*` + using `userDataDir` (from PP) to create folder with name being payload and get it to expand using blob
* Maybe others too...

This full exploit can be found in [./solve](./solve), note its Next.js payload forgery and the `LD_PRELOAD` chain is basically done by LLM and it complicated it a bit using the method from [ASIS CTF 2022 - xtr](https://www.kalmarunionen.dk/writeups/2022/asis/xtr/) when it is not really needed. 

### Appendix - A special Chromium to Shell route

The third route to get shell from Chromium is a bit more interesting due to how Alpine's Chromium wrapper works:

```sh
CHROMIUM_FLAGS="$CHROMIUM_FLAGS ${CHROMIUM_USER_FLAGS:+"$CHROMIUM_USER_FLAGS"}"
chromium ${CHROMIUM_FLAGS} "$@"
```

Note the `CHROMIUM_FLAGS` is not quoted, so if it contains space then it get expanded into several arguments passed into chromium, and glob would be resolved if it exist. At the same time, we know that `--*-cmd-prefix=` will split the argument at space and run it with `execve()`, so it have the following behavior:

* `chromium '--renderer-cmd-prefix=sh -c echo 123'`: echo nothing
* `chromium '--renderer-cmd-prefix=sh -c echo${IFS}123'`: echo 123
* `chromium '--renderer-cmd-prefix=sh${IFS}-c${IFS}echo${IFS}123'`: execvp fail

So if the `CHROMIUM_USER_FLAGS` contains `--renderer-cmd-prefix=sh*`, the shell will try to search for file or folder matching the glob, allowing us to create a folder at cwd using `userDataDir` PP gadget with name being the payload: `--renderer-cmd-prefix=sh -c echo${IFS}123`. Note the space in it does not get expanded again, so the entire argument is a single `argv` argument to Chromium.
