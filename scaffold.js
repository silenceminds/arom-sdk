import fs from 'node:fs';
import path from 'node:path';

const dirs = [
  'src/core',
  'src/modules',
  'src/types',
];

for (const dir of dirs) {
  const resolved = path.resolve(process.cwd(), dir);
  if (!fs.existsSync(resolved)) {
    fs.mkdirSync(resolved, { recursive: true });
    console.log(`[Created Directory] ${dir}`);
  }
}

console.log('AROM SDK directory architecture is verified and ready for compilation.');