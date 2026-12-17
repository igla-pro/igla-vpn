package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;import java.nio.*;import org.json.*;
public class CallTransportPolicyTest {
 private static final String V="vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@192.0.2.1:443?security=tls&encryption=none&flow=";
 private String flow(String config,boolean x)throws Exception{JSONObject p=new JSONObject(config).getJSONArray("outbounds").getJSONObject(0);return x?p.getJSONObject("settings").optString("flow"):p.optString("flow");}
 @Test public void visionCompatibility()throws Exception{
  String base=XrayConfig.create(Profile.parse(V+"xtls-rprx-vision"));
  String converted=ConnectionSettings.compileOutbound(base,true,ConnectionSettings.defaults());
  assertEquals("xtls-rprx-vision-udp443",flow(converted,true));
  assertEquals(converted,ConnectionSettings.compileOutbound(converted,true,ConnectionSettings.defaults()));
  ConnectionSettings off=new ConnectionSettings(1500,18,false,false,60,15,false,false,false,false,ConnectionSettings.IpMode.DUAL,true,false);
  assertEquals(base,ConnectionSettings.compileOutbound(base,true,off));assertFalse(ConnectionSettings.deserialize(off.serialize()).visionUdp443);
  ConnectionSettings blocked=new ConnectionSettings(1500,18,false,false,60,15,false,false,false,false,ConnectionSettings.IpMode.DUAL,false);
  assertEquals(base,ConnectionSettings.compileOutbound(base,true,blocked));
  assertEquals("xtls-rprx-vision",flow(SingBoxConfig.create(Profile.parse(V+"xtls-rprx-vision-udp443")),false));
  String noVision=XrayConfig.create(Profile.parse("vless://c05badbe-df6d-4bd9-841d-71bbf05db5ad@192.0.2.1:443?encryption=none"));
  assertEquals(noVision,ConnectionSettings.compileOutbound(noVision,true,ConnectionSettings.defaults()));
 }
 @Test public void stunStrictValidation(){
  byte[] id=new byte[12];id[0]=42;assertEquals(20,StunBinding.request(id).length);
  byte[] response=ByteBuffer.allocate(32).putShort((short)0x0101).putShort((short)12).putInt(StunBinding.COOKIE).put(id).putShort((short)0x0020).putShort((short)8).put((byte)0).put((byte)1).putShort((short)(50000^(StunBinding.COOKIE>>>16))).putInt(0xc0000201^StunBinding.COOKIE).array();
  StunBinding.Mapping m=StunBinding.response(response,response.length,id);assertNotNull(m);assertEquals(50000,m.port);assertArrayEquals(new byte[]{(byte)192,0,2,1},m.address);
  assertNull(StunBinding.response(response,response.length,new byte[12]));assertNull(StunBinding.response(response,31,id));
  response[1]=0x11;assertNull(StunBinding.response(response,response.length,id));
 }
 @Test public void ipv6AndSameMapping(){
  byte[] id=new byte[12],addr=new byte[16];addr[0]=0x20;addr[1]=1;addr[15]=1;
  byte[] mask=ByteBuffer.allocate(16).putInt(StunBinding.COOKIE).put(id).array(),enc=addr.clone();for(int i=0;i<16;i++)enc[i]^=mask[i];
  byte[] res=ByteBuffer.allocate(44).putShort((short)0x0101).putShort((short)24).putInt(StunBinding.COOKIE).put(id).putShort((short)0x0020).putShort((short)20).put((byte)0).put((byte)2).putShort((short)(4321^(StunBinding.COOKIE>>>16))).put(enc).array();
  StunBinding.Mapping m=StunBinding.response(res,res.length,id);assertNotNull(m);assertTrue(m.same(new StunBinding.Mapping(addr,4321)));assertFalse(m.same(new StunBinding.Mapping(addr,4322)));assertTrue(m.sameAddress(new StunBinding.Mapping(addr,4322)));
 }
}
