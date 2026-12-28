
const Sealing=(()=>{
// File layout: 16-byte salt, 12-byte IV, AES-256-GCM ciphertext. The purpose is
// authenticated, so a label dictionary cannot be opened as a mapping.
async function vaultKey(password,salt){
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
const sealing=(iv,purpose)=>({name:'AES-GCM',iv,additionalData:new TextEncoder().encode(purpose)});
async function seal(text,password,purpose){
  const head=crypto.getRandomValues(new Uint8Array(28));
  const data=await crypto.subtle.encrypt(sealing(head.slice(16),purpose),await vaultKey(password,head.slice(0,16)),new TextEncoder().encode(text));
  const file=new Uint8Array(28+data.byteLength);file.set(head);file.set(new Uint8Array(data),28);return file;
}
async function unseal(file,password,purpose){
  const bytes=new Uint8Array(file.arrayBuffer?await file.arrayBuffer():file);
  return new TextDecoder().decode(await crypto.subtle.decrypt(sealing(bytes.slice(16,28),purpose),await vaultKey(password,bytes.slice(0,16)),bytes.slice(28)));
}
return {seal,unseal};
})();
