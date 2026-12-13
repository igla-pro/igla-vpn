package pro.igla.vpn;

import org.junit.Test;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import static org.junit.Assert.*;

public class SingBoxTunConfigTest {
    @Test public void syntheticTcpPeerIsNeitherNetworkNorBroadcast() throws Exception {
        String[] prefix = SingBoxTunConfig.inbound().getJSONArray("address").getString(0).split("/");
        int address = ByteBuffer.wrap(InetAddress.getByName(prefix[0]).getAddress()).getInt();
        int mask = -1 << (32 - Integer.parseInt(prefix[1]));
        int network = address & mask;
        int broadcast = network | ~mask;
        int peer = address + 1;
        assertEquals(network, peer & mask);
        assertNotEquals(network, address);
        assertNotEquals(broadcast, address);
        assertNotEquals(network, peer);
        assertNotEquals(broadcast, peer);
    }
}
