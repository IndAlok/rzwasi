// SHARE=k/n node -r share.cjs same.cjs <old> <new> <group or job>…: the k-th of n parts of these jobs.
// jobs whose file is not on this machine are left out by name.
const { existsSync } = require('node:fs');
const { dirname, join } = require('node:path');
const plan = require(join(dirname(process.argv[1]), 'plan.cjs'));
const [k, n] = process.env.SHARE.split('/').map(Number), wanted = process.argv.slice(4);
const groups = wanted.filter((word) => word in plan), names = wanted.filter((word) => !(word in plan));
let at = 0;
const missing = [];
for (const group of Object.keys(plan)) {
  const all = plan[group], chosen = [];
  if (groups.includes(group) || names.length) {
    for (const job of all()) {
      const [name, steps] = job;
      if (!groups.includes(group) && !names.some((part) => name.includes(part))) continue;
      if (steps.some(([step, value]) => /^(re)?open$/.test(step) && !existsSync(value[0]))) missing.push(name);
      else if (at++ % n === k - 1) chosen.push(job);
    }
  }
  plan[group] = () => chosen;
}
if (missing.length) console.log(`left out, their files are not on this machine: ${missing.join(' ')}`);
