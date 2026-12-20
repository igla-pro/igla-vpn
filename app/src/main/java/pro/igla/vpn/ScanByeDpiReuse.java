package pro.igla.vpn;

/** Conservative lease validation: never reuse across a network, strategy or
 * process change. An empty fingerprint means identity cannot be established. */
final class ScanByeDpiReuse {
    private ScanByeDpiReuse(){}
    static boolean canReuse(int port,boolean running,Object boundNetwork,Object currentNetwork,
                            String boundFingerprint,String currentFingerprint,String boundStrategy,String currentStrategy){
        return port>0&&running&&boundNetwork!=null&&boundNetwork.equals(currentNetwork)
            &&ScanNetwork.matches(boundFingerprint,currentFingerprint)
            &&boundStrategy!=null&&!boundStrategy.isEmpty()&&boundStrategy.equals(currentStrategy);
    }
}
