import { ZSTDDecoder } from 'zstddec'

// Only self-contained output frames enter this worker. In particular it has
// no WebSocket, input, ticket, host identifier or recovery secret.
const decoder=new ZSTDDecoder()
decoder.init().then(()=>{
  self.onmessage=({data:{id,frame}}:MessageEvent<{id:number;frame:ArrayBuffer}>)=>{
    try{
      const size=new DataView(frame).getUint16(1)
      const compressed=new Uint8Array(frame,3)
      // Always supply a bounded destination. Never allocate from the size
      // reported inside compressed data or carry a dictionary across frames.
      if(size<512||size>32768||!compressed.length||compressed.length>=size)throw new Error()
      const bytes=decoder.decode(compressed,size)
      if(bytes.byteLength!==size)throw new Error()
      self.postMessage({id,bytes},{transfer:[bytes.buffer]})
    }catch{
      self.postMessage({id})
    }
  }
  self.postMessage({ready:true})
}).catch(()=>self.postMessage({ready:false}))
