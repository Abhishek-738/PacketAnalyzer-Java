
package com.packetanalyzer;

import java.util.List;

import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;

public class NetworkInterfaceManager {

    public static void listInterfaces() {

        try {
            List<PcapNetworkInterface> devices =
                    Pcaps.findAllDevs();

            if (devices == null || devices.isEmpty()) {
                System.out.println("No network interfaces found.");
                return;
            }

            System.out.println("\n===== AVAILABLE NETWORK INTERFACES =====");

            for (int i = 0; i < devices.size(); i++) {

                PcapNetworkInterface device = devices.get(i);

                System.out.println("\n[" + i + "]");
                System.out.println("Name: " + device.getName());
                System.out.println("Description: " + device.getDescription());
                System.out.println("Addresses: " + device.getAddresses());
            }

        } catch (Exception e) {
            System.out.println("Error detecting interfaces: "
                    + e.getMessage());
        }
    }
}
