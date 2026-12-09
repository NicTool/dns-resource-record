import RR from './rr.js'
import { registerRdataFormats } from './lib/nictool.js'
import A from './rr/a.js'
import AAAA from './rr/aaaa.js'
import APL from './rr/apl.js'
import CAA from './rr/caa.js'
import CERT from './rr/cert.js'
import CNAME from './rr/cname.js'
import DHCID from './rr/dhcid.js'
import DNAME from './rr/dname.js'
import DNSKEY from './rr/dnskey.js'
import DS from './rr/ds.js'
import HINFO from './rr/hinfo.js'
import HIP from './rr/hip.js'
import HTTPS from './rr/https.js'
import IPSECKEY from './rr/ipseckey.js'
import KEY from './rr/key.js'
import KX from './rr/kx.js'
import LOC from './rr/loc.js'
import MX from './rr/mx.js'
import NAPTR from './rr/naptr.js'
import NS from './rr/ns.js'
import NSEC from './rr/nsec.js'
import NSEC3 from './rr/nsec3.js'
import NSEC3PARAM from './rr/nsec3param.js'
import NXT from './rr/nxt.js'
import OPENPGPKEY from './rr/openpgpkey.js'
import PTR from './rr/ptr.js'
import RP from './rr/rp.js'
import RRSIG from './rr/rrsig.js'
import SIG from './rr/sig.js'
import SMIMEA from './rr/smimea.js'
import SOA from './rr/soa.js'
import SPF from './rr/spf.js'
import SRV from './rr/srv.js'
import SSHFP from './rr/sshfp.js'
import SVCB from './rr/svcb.js'
import TLSA from './rr/tlsa.js'
import TSIG from './rr/tsig.js'
import TXT from './rr/txt.js'
import UNKNOWN from './rr/unknown.js'
import URI from './rr/uri.js'
import WKS from './rr/wks.js'
import { typeNameToId } from './lib/binary.js'

const typeMap = {}
const classes = [
  A,
  AAAA,
  APL,
  CAA,
  CERT,
  CNAME,
  DHCID,
  DNAME,
  DNSKEY,
  DS,
  HINFO,
  HIP,
  HTTPS,
  IPSECKEY,
  KEY,
  KX,
  LOC,
  MX,
  NAPTR,
  NS,
  NSEC,
  NSEC3,
  NSEC3PARAM,
  NXT,
  OPENPGPKEY,
  PTR,
  RP,
  RRSIG,
  SIG,
  SMIMEA,
  SSHFP,
  SOA,
  SPF,
  SRV,
  SVCB,
  TLSA,
  TSIG,
  TXT,
  URI,
  WKS,
]

for (const c of classes) {
  const id = c.getTypeId()
  typeMap[id] = c.typeName
  typeMap[c.typeName] = id
}

registerRdataFormats(classes)

// UNKNOWN stays out of the classes array: its type id is per-instance and an
// undefined static typeId would poison typeMap.
const classByName = {}
for (const c of classes) classByName[c.typeName] = c

// 'MX' | 'TYPE731' (RFC 3597 §5) | 731 -> RR class constructor.
// Resolvable types without an implemented class (e.g. AFSDB) resolve to
// UNKNOWN; unresolvable names throw.
export function classFor(type) {
  return classByName[typeMap[typeNameToId(type)]] ?? UNKNOWN
}

export {
  A,
  AAAA,
  APL,
  CAA,
  CERT,
  CNAME,
  DHCID,
  DNAME,
  DNSKEY,
  DS,
  HINFO,
  HIP,
  HTTPS,
  IPSECKEY,
  KEY,
  KX,
  LOC,
  MX,
  NAPTR,
  NS,
  NSEC,
  NSEC3,
  NSEC3PARAM,
  NXT,
  OPENPGPKEY,
  PTR,
  RP,
  RRSIG,
  SIG,
  SMIMEA,
  SSHFP,
  SOA,
  SPF,
  SRV,
  SVCB,
  TLSA,
  TSIG,
  TXT,
  UNKNOWN,
  URI,
  WKS,
  typeMap,
}

export { getMap, applyMap, unApplyMap } from './lib/nictool.js'
export { lowercaseName } from './lib/name.js'

export default RR
