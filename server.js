import http from "node:http";
import { PORT, SERVICE_NAME } from "./src/config.js";
import { routeRequest } from "./src/router.js";

const server = http.createServer((req, res) => routeRequest(req, res));

server.listen(PORT, () => {
  console.log(`${SERVICE_NAME} listening on http://127.0.0.1:${PORT}`);
});
