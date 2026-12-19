// Entry point. Each page module registers itself with registerView.
// To add a page, write a module and import it here.
import { start } from "./app.js";
import "./overview.js";
import "./map.js";
import "./findings.js";
import "./devices.js";
import "./actions.js";
import "./peers.js";
import "./integrations.js";
import "./system.js";
import "./account.js";

start();
