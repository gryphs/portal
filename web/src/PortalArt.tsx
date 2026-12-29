// An isometric network illustration, composed of local SVG primitives.
function ServerStack({ x, y, scale = 1 }: { x: number; y: number; scale?: number }) {
  return <g transform={`translate(${x} ${y}) scale(${scale})`}>
    <ellipse rx="87" ry="37" fill="url(#node-glow)" opacity=".75"/>
    {[0, -18, -36].map(offset => <g key={offset} transform={`translate(0 ${offset})`} strokeLinejoin="round">
      <path d="M -49 -23 L 0 1 L 49 -23 V -12 L 0 13 L -49 -12 Z" fill="#121d3a" stroke="#5476bb"/>
      <path d="M0 1 49 -23V -12L0 13Z" fill="#203762"/>
      <path d="M -49 -23 L 0 -47 L 49 -23 L 0 1 Z" fill="url(#node-top)" stroke="#82acff"/>
      <path d="M-39 -14l11 5" stroke="#6590d2" strokeWidth="2" strokeLinecap="round"/>
      <circle cx="37" cy="-11" r="2" fill="#6df9e1"/>
      <circle cx="30" cy="-7.5" r="1.7" fill="#7ea7ff"/>
    </g>)}
    <path d="M-26 -59 0 -72 26 -59 0 -46Z" fill="none" stroke="#658ed7"/>
    <path d="M-15 -59 0 -66 15 -59 0 -52Z" fill="#69adff" opacity=".8"/>
    <path d="M0 -59v-48" stroke="#8ac4ff" strokeDasharray="2 4" opacity=".8"/>
    <circle cy="-108" r="3" fill="#83d8ff"/>
  </g>
}

export function PortalArt() {
  const links = [
    'M318 316 200 374Q192 378 183 374L88 328',
    'M318 316 421 365Q432 371 443 365L552 311',
    'M318 316 437 257Q445 252 437 247L485 223',
  ]
  return <svg className="portal-art" viewBox="0 0 660 490" aria-hidden="true" fill="none">
    <defs>
      <linearGradient id="frame-edge" x1="0" x2=".8" y1=".5" y2="1">
        <stop stopColor="#92e2ff"/><stop offset=".35" stopColor="#5278ff"/><stop offset=".78" stopColor="#957cff"/><stop offset="1" stopColor="#4a86ff"/>
      </linearGradient>
      <linearGradient id="node-top" x1="0" y1="0" x2="1" y2="1">
        <stop stopColor="#253870"/><stop offset="1" stopColor="#315896"/>
      </linearGradient>
      <linearGradient id="beam" x1="0" y1="1" x2="0" y2="0">
        <stop stopColor="#476cff" stopOpacity=".4"/><stop offset="1" stopColor="#1384ff" stopOpacity="0"/>
      </linearGradient>
      <radialGradient id="node-glow">
        <stop stopColor="#3c74fe" stopOpacity=".64"/><stop offset="1" stopColor="#2b5cff" stopOpacity="0"/>
      </radialGradient>
      <radialGradient id="tunnel-light">
        <stop stopColor="#5065ff" stopOpacity=".03"/><stop offset=".73" stopColor="#395bff" stopOpacity=".14"/><stop offset="1" stopColor="#598bff" stopOpacity=".8"/>
      </radialGradient>
      <radialGradient id="grid-fade">
        <stop stopColor="white"/><stop offset="1" stopColor="white" stopOpacity="0"/>
      </radialGradient>
      <pattern id="grid-iso" width="70" height="35" patternUnits="userSpaceOnUse">
        <path d="M0 0 70 35M0 35 70 0" stroke="#628eff" opacity=".32" strokeWidth=".8"/>
      </pattern>
      <mask id="floor-fade"><ellipse cx="330" cy="321" rx="355" ry="184" fill="url(#grid-fade)"/></mask>
      <filter id="soft-glow" x="-.5" y="-.5" width="2" height="2"><feGaussianBlur stdDeviation="7"/></filter>
    </defs>
    <rect width="660" height="490" fill="url(#grid-iso)" mask="url(#floor-fade)"/>
    <ellipse cx="320" cy="317" rx="262" ry="123" stroke="#597ac4" strokeDasharray="3 9" opacity=".42"/>
    <ellipse cx="320" cy="317" rx="201" ry="92" stroke="#4b75cf" opacity=".27"/>
    {links.map((d,i) => <g key={d}>
      <path d={d} stroke="#5778d3" strokeWidth="1.6"/>
      <path d={d} stroke="#9cdfff" strokeWidth="2.1" strokeDasharray="20 290" className="flow-line" style={{animationDelay:-i * 1.7 + 's'}}/>
    </g>)}
    <ServerStack x={494} y={223} scale={.74}/>
    <ellipse cx="319" cy="316" rx="140" ry="61" fill="url(#node-glow)"/>
    <ellipse cx="319" cy="316" rx="99" ry="42" stroke="#4e85fa" strokeWidth="1" fill="#192d60" fillOpacity=".42"/>
    <ellipse cx="319" cy="316" rx="84" ry="36" stroke="#7abaff" opacity=".74" strokeDasharray="3 4"/>
    <ellipse cx="319" cy="316" rx="66" ry="27" stroke="#719fff" strokeWidth="2"/>
    <path d="M250 315V138H389V315q-68 44-139 0Z" fill="url(#beam)"/>
    <g transform="translate(314 177) rotate(32)">
      <ellipse rx="104" ry="142" stroke="url(#frame-edge)" strokeWidth="17" opacity=".48" filter="url(#soft-glow)"/>
      <ellipse rx="121" ry="158" stroke="#809eff" opacity=".55" strokeDasharray="2 10"/>
      <ellipse rx="115" ry="151" stroke="#5b7cd9" opacity=".7"/>
      <ellipse rx="104" ry="140" fill="url(#tunnel-light)" stroke="url(#frame-edge)" strokeWidth="5"/>
      <ellipse rx="101" ry="137" stroke="#9acaff" strokeWidth="1.3"/>
      {Array.from({ length: 22 }, (_,i) => <ellipse key={i} cx={i*1.72} cy={-i*1.3} rx={96-i*3.15} ry={130-i*4.3} stroke="url(#frame-edge)" opacity={.88-i*.035} strokeWidth={i%4 === 0 ? 1.4 : .8}/>)}
      <path d="M-100 -75A115 152 0 0 1 62 -128" stroke="#a8f3ff" strokeWidth="2.5" strokeLinecap="round"/>
      <path d="M113 26A115 152 0 0 1 8 151" stroke="#ae96ff" strokeWidth="3" strokeLinecap="round"/>
      {Array.from({length: 58}, (_,i) => {
        const a = i * 2.4, r = ((i * 23) % 97)/100
        return <circle key={i} cx={Math.cos(a)*r*92} cy={Math.sin(a)*r*137} r={i%3*.45+.45} fill="#b7e9ff" opacity={.25+i%6*.1}/>
      })}
    </g>
    <g opacity=".8">
      <path d="M145 226V119M113 238V183M530 117V58M469 365V306" stroke="#5f94f2" strokeDasharray="2 5"/>
      <circle cx="145" cy="117" r="3" fill="#82d8ff"/><circle cx="113" cy="181" r="2.5" fill="#629eff"/>
      <circle cx="530" cy="56" r="3" fill="#849dff"/><circle cx="469" cy="304" r="2.4" fill="#74d2ff"/>
      <circle cx="120" cy="375" r="3" fill="#879cff"/><circle cx="430" cy="367" r="3.5" fill="#a2e8fc"/>
      <path d="M77 139h12m-6 -6v12M204 413h10m-5 -5v10M556 182h8m-4 -4v8M418 57h12m-6 -6v12" stroke="#79a2ff"/>
    </g>
    <ServerStack x={102} y={318} scale={.94}/>
    <ServerStack x={533} y={332} scale={1.04}/>
  </svg>
}
