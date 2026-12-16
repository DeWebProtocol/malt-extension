const utf8 = new TextEncoder()
const parse = value => JSON.parse(typeof value === 'string' ? value : new TextDecoder().decode(value))

// Rebuild the Map locally on reads as well as writes. Only opaque names and
// ciphertext CIDs enter the MALT writer. The Gateway never chooses the Root.
export async function buildMap(manifest, entries) {
  const {createBrowserMaltWriter} = await import('../writer/writer.mjs')
  const writer = await createBrowserMaltWriter({baseURL: new URL('../writer/', import.meta.url).href})
  try {
    const binding = (label,cid) => ({label:btoa(label), target:{'/':cid}})
    const state = {
      descriptor:{version:0, layout:1, derivation_profile:2, vc_profile:1},
      entries:[binding('manifest', manifest), ...entries.filter(e => e.kind === 'file').map(e => binding(e.id,e.cid))]
    }
    const handle = parse(await writer.createAuthentication('kzg', utf8.encode(JSON.stringify(state))))
    const candidate = parse(await writer.exportAuthentication('kzg', utf8.encode(handle.handle)))
    if (!candidate.root || candidate.root !== handle.root) throw new Error('The MALT writer returned an inconsistent Root.')
    return candidate
  } finally {
    writer.terminate()
  }
}
