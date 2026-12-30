// User-facing display name only; never a claim to be the account owner.
const value = (process.env.ASSISTANT_NAME || 'Assistant').trim();
if (!/^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,39}$/u.test(value)) throw Error('ASSISTANT_NAME must be a short display name');
export const assistantName = value;
export function signReply(text) {
  const escaped = assistantName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return text.trim().replace(new RegExp('\\s*[—–-]\\s*'+escaped+'\\s*$','iu'),'')+' — '+assistantName;
}
