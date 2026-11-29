package cubevs

// MMDSHostPort is the fixed TCP port of the host-side metadata service that
// Cubelet serves on the cubegw0 address. The datapath rewrites every guest
// connection to 169.254.169.254:80 to cubegw0:MMDSHostPort (see src/mmds.h).
// It lies below Cubelet's ephemeral port range (10000-19999), so a host-side
// connection to a sandbox never borrows it as a source port.
const MMDSHostPort uint16 = 8254
