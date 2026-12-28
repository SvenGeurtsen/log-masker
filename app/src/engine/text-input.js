
// Text files of Windows tools are often UTF-16. A byte order mark decides, everything
// else must be valid UTF-8. Nothing is guessed, because a wrong guess hides values.
const TextInput=(()=>{
 const encoding=bytes=>bytes[0]===0xff&&bytes[1]===0xfe?'utf-16le':bytes[0]===0xfe&&bytes[1]===0xff?'utf-16be':'utf-8';
 function decode(bytes){
  const text=new TextDecoder(encoding(bytes),{fatal:true,ignoreBOM:encoding(bytes)==='utf-8'}).decode(bytes);
  if(text.includes('\0'))throw RangeError('This is not a text file.');
  return text;
 }
 return {encoding,decode};
})();
