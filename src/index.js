function pemToBuffer(pem) {
  const b64 = pem.replace(/-----BEGIN PRIVATE KEY-----/, "")
    .replace(/-----END PRIVATE KEY-----/, "")
    .replace(/\\n/g, "")
    .replace(/\n/g, "")
    .trim();
  const binary = atob(b64);
  const buf = new ArrayBuffer(binary.length);
  const view = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) view[i] = binary.charCodeAt(i);
  return buf;
}

function str2ab(str) {
  return new TextEncoder().encode(str);
}

async function getAccessToken(env) {
  // Service Account দিয়ে Google Access Token নেওয়া
  const header = { alg: "RS256", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);
  const claim = {
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    exp: now + 3600,
    iat: now,
  };
  const enc = (obj) => btoa(JSON.stringify(obj)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const unsigned = enc(header) + "." + enc(claim);
  const key = await crypto.subtle.importKey("pkcs8",
    pemToBuffer(env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n")),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, str2ab(unsigned));
  const jwt = unsigned + "." + btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`,
  });
  const data = await res.json();
  return data.access_token;
}

async function listDocs(projectId, token, collection) {
  let allDocs = [];
  let pageToken = null;

  // যতক্ষণ পরের পেজ থাকে, ততক্ষণ আনতে থাকো
  do {
    let url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${collection}?pageSize=1000`;
    if (pageToken) url += `&pageToken=${pageToken}`;

    const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
    const data = await res.json();
    if (data.documents) allDocs.push(...data.documents);
    pageToken = data.nextPageToken || null;
  } while (pageToken);

  return allDocs;
}

async function deleteDoc(projectId, token, fullPath) {
  await fetch(`https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${fullPath}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` },
  });
}

async function handleCleanup(env) {
  const token = await getAccessToken(env);
  const projectId = env.FIREBASE_PROJECT_ID;

  const usernamesDocs = await listDocs(projectId, token, "usernames");
  const ownerDocs = await listDocs(projectId, token, "username_owner");

  // username_owner থেকে অ্যাক্টিভ নামের ম্যাপ বানাও: UID -> username
  const activeMap = {};
  for (const doc of ownerDocs) {
    const uid = doc.name.split("/").pop();
    const username = doc.fields?.username?.stringValue;
    if (username) activeMap[uid] = username;
  }

  let deleted = 0;
  for (const doc of usernamesDocs) {
    const fullPath = doc.name.split("/documents/")[1]; // usernames/xxx
    const username = doc.name.split("/").pop();
    const ownerUid = doc.fields?.ownerUid?.stringValue;
    const createdAt = doc.fields?.createdAt?.timestampValue;

    let shouldDelete = false;

    // কেস ১: ownerUid নাই বা ওই UID এর অ্যাক্টিভ নামের সাথে মিলে না
    // আর বানানোর ১০ মিনিট পার হয়ে গেছে (নতুন বানানোকে সাথে সাথে ডিলিট করবো না)
    if (!ownerUid) {
      shouldDelete = true;
    } else if (activeMap[ownerUid] !== username) {
      // এইটা অ্যাক্টিভ না, অরফান / ফেক হতে পারে
      // ১০ মিনিটের বেশি পুরানো হলে ডিলিট
      if (createdAt) {
        const ageMin = (Date.now() - new Date(createdAt).getTime()) / 60000;
        if (ageMin > 10) shouldDelete = true;
      } else {
        shouldDelete = true;
      }
    }

    if (shouldDelete) {
      await deleteDoc(projectId, token, fullPath);
      deleted++;
    }
  }

  return `Deleted ${deleted} orphan usernames out of ${usernamesDocs.length}`;
}

export default {
  async fetch(request, env) {
    try {
      const msg = await handleCleanup(env);
      return new Response(msg);
    } catch (e) {
      return new Response("ERROR: " + e.message + " | STACK: " + e.stack, { status: 500 });
    }
  },
  // Cron Trigger - দিনে ২ বার
  async scheduled(event, env, ctx) {
    ctx.waitUntil(handleCleanup(env));
  },
};
