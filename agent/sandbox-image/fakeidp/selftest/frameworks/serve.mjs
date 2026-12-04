import { createServer, request } from "node:http";
import { readFileSync } from "node:fs";

createServer((req, res) => {
  if (req.url.startsWith("/api/")) {
    const up = request({ host: "localhost", port: 5080, path: req.url, method: req.method, headers: req.headers }, (r) => {
      res.writeHead(r.statusCode, r.headers);
      r.pipe(res);
    });
    req.pipe(up);
    return;
  }
  const file = req.url.startsWith("/app.js") ? "app.js" : "index.html";
  res.writeHead(200, { "content-type": file.endsWith(".js") ? "text/javascript" : "text/html" });
  res.end(readFileSync(file));
}).listen(3000);
