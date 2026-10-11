import { AromClient } from './dist/index.js';

// Initialize the client (it will default to https://arom-one.vercel.app/api)
const arom = new AromClient({
  apiKey: 'test-sovereign-key',
  timeoutMs: 5000 
});

async function runTest() {
  console.log('Testing AROM SDK...');
  
  try {
    // Test the network telemetry module
    const searchResult = await arom.search.query('Euler One Microkernel Determinism');
    console.log('Search Output:', searchResult);
  } catch (error) {
    console.log('SDK caught an error (expected if API keys are missing/invalid):');
    console.error(error.message, '-> HTTP', error.status);
  }
}

runTest();