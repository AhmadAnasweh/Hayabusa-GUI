// Stand-in "browser" for launcher tests (HAYABUSA_GUI_BROWSER=node, HAYABUSA_GUI_BROWSER_ARGS=<this file>): records
// the URL the launcher asked to open, one line per call, in the file named by HG_RECORD_FILE.
require('fs').appendFileSync(process.env.HG_RECORD_FILE, `${process.argv[2] ?? ''}\n`);
