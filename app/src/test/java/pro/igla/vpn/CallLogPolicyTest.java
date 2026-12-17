package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;
public class CallLogPolicyTest{
 @Test public void exactRawLogWithIdentity(){
  String raw="12-17 16:00:00.123 42 43 W native: Failed to dial tcp: secret.example.com:443 192.0.2.1 2001:db8::1 vless://password@host UUID=abcd1234 connection refused Bearer opaque-token";
  CallLogPolicy.Entry e=CallLogPolicy.parse(raw);assertNotNull(e);assertEquals("12-17 16:00:00.123",e.time);assertEquals("42",e.pid);assertEquals("43",e.tid);assertEquals("native",e.tag);assertEquals(raw,e.line());assertTrue(e.detail.startsWith("Failed"));assertTrue(e.matches(1));assertTrue(e.matches(3));assertFalse(e.matches(4));
 }
 @Test public void allSeveritiesAndMalformed(){
  CallLogPolicy.Entry e=CallLogPolicy.parse("12-17 16:00:00.123 42 43 D RenderThread: bufferQueue error");assertNotNull(e);assertEquals("RenderThread",e.tag);assertTrue(e.matches(0));assertFalse(e.matches(1));
  assertNotNull(CallLogPolicy.parse("12-17 16:00:00.123 42 43 I Xray: startup"));
  assertNull(CallLogPolicy.parse("unattributed raw log"));
  assertEquals("UDP+DNS+ROUTING/TUN",CallLogPolicy.category("udp dns dispatch tun"));
 }
}
