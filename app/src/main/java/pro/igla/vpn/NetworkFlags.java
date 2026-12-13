package pro.igla.vpn;

/** libbox's Unix linkFlags decodes Linux IFF_* bits, not Go net.Flags ordinals. */
final class NetworkFlags {
    static final int IFF_UP = 0x1;
    static final int IFF_LOOPBACK = 0x8;
    static final int IFF_POINTOPOINT = 0x10;
    static final int IFF_MULTICAST = 0x1000;

    private NetworkFlags() { }

    static int from(boolean up, boolean loopback, boolean pointToPoint, boolean multicast) {
        return (up ? IFF_UP : 0) | (loopback ? IFF_LOOPBACK : 0)
                | (pointToPoint ? IFF_POINTOPOINT : 0) | (multicast ? IFF_MULTICAST : 0);
    }
}
