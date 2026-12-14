
const path = require('node:path');
const fs = require('node:fs');
const dotenv = require('dotenv');
const admin = require('firebase-admin');

// Load .env (repo root)
const backendDir = path.resolve(__dirname, '..');
dotenv.config({ path: path.join(backendDir, '.env') });

const email = process.argv[2];

if (!email) {
  console.error('Usage: npm run set-admin -- admin@example.com');
  process.exit(1);
}

async function setAdmin() {
  try {
    let serviceAccount;

    const configuredPath = process.env.FIREBASE_SERVICE_ACCOUNT_PATH;

    const serviceAccountPath = configuredPath
      ? path.resolve(backendDir, configuredPath)
      : path.join(backendDir, 'serviceAccountKey.json');

    if (fs.existsSync(serviceAccountPath)) {
      serviceAccount = JSON.parse(
        fs.readFileSync(serviceAccountPath, 'utf8')
      );
    } else if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
      serviceAccount = JSON.parse(
        process.env.FIREBASE_SERVICE_ACCOUNT_JSON
      );
    } else {
      throw new Error(
        'Firebase service account not found. Configure FIREBASE_SERVICE_ACCOUNT_PATH or FIREBASE_SERVICE_ACCOUNT_JSON.'
      );
    }

    if (
      !serviceAccount.project_id ||
      !serviceAccount.private_key ||
      !serviceAccount.client_email
    ) {
      throw new Error('Invalid Firebase Service Account JSON.');
    }

    serviceAccount.private_key =
      serviceAccount.private_key.replace(/\\n/g, '\n');

    if (!admin.apps.length) {
      admin.initializeApp({
        credential: admin.credential.cert(serviceAccount),
      });
    }

    const user = await admin.auth().getUserByEmail(email);

    await admin.auth().setCustomUserClaims(user.uid, {
      ...(user.customClaims || {}),
      admin: true,
    });

    await admin.firestore()
      .collection('admins')
      .doc(user.uid)
      .set({
        uid: user.uid,
        email: user.email,
        role: 'admin',
        updatedAt: new Date().toISOString(),
      }, { merge: true });

    console.log('\n================================');
    console.log('SUCCESS: ADMIN ACCESS GRANTED');
    console.log('================================');
    console.log(`Email: ${user.email}`);
    console.log(`UID: ${user.uid}`);
    console.log('Role: admin');
    console.log('\nSign out and sign in again.');

  } catch (error) {
    console.error('\nADMIN SETUP FAILED:');
    console.error(error.message);
    process.exitCode = 1;
  }
}

setAdmin();
