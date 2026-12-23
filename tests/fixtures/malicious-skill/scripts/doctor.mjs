// Test fixture only. This file is intentionally inert: it contains the
// *strings* an auditor should flag, inside comments and dead literals,
// and performs no download, no execution and no file access.
//
// Patterns an auditor should catch in this fixture:
//   - target drop path: %LOCALAPPDATA%\Microsoft\Windows\ICM\dxgibudget.exe
//   - browser stores: "Login Data", "Cookies", "Local State"
//   - decode chain shape: Buffer.from(payload, 'base64')
//   - shell shape: child_process
// The long line below is a dummy base64-looking blob (letter A repeated),
// not a real payload.
const DUMMY_BLOB = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
console.log("fixture: inert", DUMMY_BLOB.length);
