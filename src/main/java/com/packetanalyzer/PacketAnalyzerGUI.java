package com.packetanalyzer;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;

import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.table.DefaultTableModel;

import org.pcap4j.core.PcapNetworkInterface;

public class PacketAnalyzerGUI extends JFrame {

    // Professional Light Theme: soft grey, white, royal blue and teal
    private static final Color BACKGROUND = new Color(241, 245, 249);
    private static final Color CARD = Color.WHITE;
    private static final Color PANEL = new Color(248, 250, 252);
    private static final Color BORDER = new Color(226, 232, 240);
    private static final Color BLUE = new Color(37, 99, 235);
    private static final Color CYAN = new Color(8, 145, 178);
    private static final Color GREEN = new Color(13, 148, 136);
    private static final Color RED = new Color(220, 38, 38);
    private static final Color TEXT = new Color(30, 41, 59);
    private static final Color MUTED = new Color(100, 116, 139);

    private final LiveCaptureService captureService =
            new LiveCaptureService();

    private JComboBox<PcapNetworkInterface> interfaceBox;

    private JButton startButton;
    private JButton stopButton;
    private JLabel statusLabel;

    private JLabel totalLabel;
    private JLabel tcpLabel;
    private JLabel udpLabel;
    private JLabel otherLabel;
    private JLabel bytesLabel;

    private JTable packetTable;
    private DefaultTableModel tableModel;

    private JTextArea detailsArea;

    private long totalPackets = 0;
    private long tcpPackets = 0;
    private long udpPackets = 0;
    private long otherPackets = 0;
    private long totalBytes = 0;

    public PacketAnalyzerGUI() {

        setTitle("Network Packet Analyzer - Java DPI Engine");
        setSize(1450, 850);
        setMinimumSize(new Dimension(1050, 700));
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        setLocationRelativeTo(null);

        getContentPane().setBackground(BACKGROUND);

        buildUI();
        loadInterfaces();

        addWindowListener(new java.awt.event.WindowAdapter() {

            @Override
            public void windowClosing(java.awt.event.WindowEvent e) {

                captureService.stopCapture();
                dispose();
                System.exit(0);
            }
        });
    }

    private void buildUI() {

        setLayout(new BorderLayout(8, 8));

        // ================= HEADER =================

        JPanel header = new JPanel(new BorderLayout());

        header.setBackground(BACKGROUND);
        header.setBorder(
                BorderFactory.createEmptyBorder(10, 20, 4, 20)
        );

        JLabel title = new JLabel("NETWORK PACKET ANALYZER");

        title.setForeground(TEXT);
        title.setFont(new Font("Segoe UI", Font.BOLD, 27));

        JLabel subtitle = new JLabel(
                "Real-Time Traffic Monitoring | Deep Packet Inspection"
        );

        subtitle.setForeground(MUTED);
        subtitle.setFont(new Font("Segoe UI", Font.PLAIN, 13));

        JPanel titlePanel = new JPanel(
                new GridLayout(2, 1, 0, 6)
        );

        titlePanel.setBackground(BACKGROUND);
        titlePanel.add(title);
        titlePanel.add(subtitle);

        statusLabel = new JLabel("● STOPPED");

        statusLabel.setForeground(RED);
        statusLabel.setFont(
                new Font("Segoe UI", Font.BOLD, 14)
        );

        header.add(titlePanel, BorderLayout.WEST);
        header.add(statusLabel, BorderLayout.EAST);

        add(header, BorderLayout.NORTH);

        // ================= MAIN PANEL =================

        JPanel mainPanel = new JPanel(
                new BorderLayout(8, 10)
        );

        mainPanel.setBackground(BACKGROUND);

        mainPanel.setBorder(
                BorderFactory.createEmptyBorder(2, 20, 10, 20)
        );

        // ================= STATISTICS =================

        JPanel topPanel = new JPanel(
                new BorderLayout(10, 15)
        );

        topPanel.setBackground(BACKGROUND);

        JPanel statsPanel = new JPanel(
                new GridLayout(1, 5, 10, 0)
        );

        statsPanel.setBackground(BACKGROUND);

        totalLabel = new JLabel("0");
        tcpLabel = new JLabel("0");
        udpLabel = new JLabel("0");
        otherLabel = new JLabel("0");
        bytesLabel = new JLabel("0 B");

        statsPanel.add(createStatCard(
                "TOTAL PACKETS", totalLabel, BLUE
        ));

        statsPanel.add(createStatCard(
                "TCP PACKETS", tcpLabel, GREEN
        ));

        statsPanel.add(createStatCard(
                "UDP PACKETS", udpLabel, CYAN
        ));

        statsPanel.add(createStatCard(
                "OTHER PACKETS", otherLabel,
                new Color(255, 184, 77)
        ));

        statsPanel.add(createStatCard(
                "TOTAL DATA", bytesLabel,
                new Color(0, 220, 255)
        ));

        // ================= CONTROLS =================

        JPanel controlPanel = new JPanel(
                new FlowLayout(FlowLayout.LEFT, 10, 6)
        );

        controlPanel.setBackground(CARD);

        controlPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(BORDER),
                        BorderFactory.createEmptyBorder(5, 12, 5, 12)
                )
        );

        JLabel interfaceText = new JLabel("Network Interface:");

        interfaceText.setForeground(TEXT);
        interfaceText.setFont(
                new Font("Segoe UI", Font.BOLD, 12)
        );

        interfaceBox = new JComboBox<>();

        interfaceBox.setPreferredSize(
                new Dimension(370, 36)
        );

        interfaceBox.setFont(
                new Font("Segoe UI", Font.PLAIN, 12)
        );

        interfaceBox.setBackground(PANEL);
        interfaceBox.setForeground(TEXT);

        JButton refreshButton = new JButton("\u27F3  Refresh");

        styleButton(refreshButton, new Color(71, 85, 105));

        startButton = new JButton("\u25B6  Start Capture");

        styleButton(startButton, BLUE);

        stopButton = new JButton("\u25A0  Stop Capture");

        styleButton(stopButton, new Color(220, 38, 38));

        stopButton.setEnabled(false);

        controlPanel.add(interfaceText);
        controlPanel.add(interfaceBox);
        controlPanel.add(refreshButton);
        controlPanel.add(startButton);
        controlPanel.add(stopButton);

        topPanel.add(statsPanel, BorderLayout.NORTH);
        topPanel.add(controlPanel, BorderLayout.SOUTH);

        mainPanel.add(topPanel, BorderLayout.NORTH);

        // ================= PACKET TABLE =================

        String[] columns = {
                "No.",
                "Source IP",
                "Source Port",
                "Destination IP",
                "Destination Port",
                "Protocol",
                "Application",
                "Size (Bytes)",
                "Capture Time"
        };

        tableModel = new DefaultTableModel(columns, 0) {

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        packetTable = new JTable(tableModel);

        packetTable.setBackground(CARD);
        packetTable.setForeground(TEXT);

        packetTable.setGridColor(BORDER);

        packetTable.setSelectionBackground(
                new Color(219, 234, 254)
        );

        packetTable.setSelectionForeground(new Color(30, 64, 175));

        packetTable.setRowHeight(34);
        packetTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        packetTable.setCellSelectionEnabled(false);
        packetTable.setRowSelectionAllowed(true);

        packetTable.setFont(
                new Font("Segoe UI", Font.PLAIN, 12)
        );

        packetTable.setAutoResizeMode(
                JTable.AUTO_RESIZE_OFF
        );

        packetTable.setShowGrid(true);
        packetTable.setFillsViewportHeight(true);

        // Table Header Styling

        packetTable.getTableHeader().setOpaque(true);

        packetTable.getTableHeader().setBackground(new Color(226, 232, 240));

        packetTable.getTableHeader().setForeground(new Color(30, 64, 175));

        packetTable.getTableHeader().setFont(
                new Font("Segoe UI", Font.BOLD, 12)
        );

        packetTable.getTableHeader().setPreferredSize(
                new Dimension(0, 40)
        );

        packetTable.getTableHeader().setReorderingAllowed(false);

        packetTable.getTableHeader().setBorder(
                BorderFactory.createMatteBorder(
                        0, 0, 2, 0, new Color(203, 213, 225)
                )
        );

        // Wider columns for IPv6 addresses

        int[] widths = {
                65, 220, 110, 220, 120,
                100, 140, 110, 220
        };

        for (int i = 0; i < widths.length; i++) {

            packetTable.getColumnModel()
                    .getColumn(i)
                    .setPreferredWidth(widths[i]);
        }

        JScrollPane tableScroll = new JScrollPane(packetTable);

        tableScroll.getViewport().setBackground(CARD);

        tableScroll.setBackground(CARD);

        tableScroll.setBorder(
                BorderFactory.createLineBorder(BORDER)
        );

        tableScroll.getVerticalScrollBar().setUnitIncrement(16);

        tableScroll.getHorizontalScrollBar().setUnitIncrement(16);

        // ================= TABLE PANEL =================

        JPanel tablePanel = new JPanel(
                new BorderLayout(0, 10)
        );

        tablePanel.setBackground(BACKGROUND);

        JLabel tableTitle = new JLabel(
                "LIVE PACKET TRAFFIC"
        );

        tableTitle.setForeground(TEXT);

        tableTitle.setFont(
                new Font("Segoe UI", Font.BOLD, 16)
        );

        tablePanel.add(tableTitle, BorderLayout.NORTH);
        tablePanel.add(tableScroll, BorderLayout.CENTER);

        // ================= PACKET DETAILS =================

        JPanel detailsPanel = new JPanel(
                new BorderLayout(0, 12)
        );

        detailsPanel.setPreferredSize(
                new Dimension(270, 0)
        );

        detailsPanel.setBackground(CARD);

        detailsPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(BORDER),
                        BorderFactory.createEmptyBorder(
                                15, 15, 15, 15
                        )
                )
        );

        JLabel detailsTitle = new JLabel(
                "PACKET DETAILS"
        );

        detailsTitle.setForeground(CYAN);

        detailsTitle.setFont(
                new Font("Segoe UI", Font.BOLD, 15)
        );

        detailsArea = new JTextArea();

        detailsArea.setEditable(false);
        detailsArea.setLineWrap(true);
        detailsArea.setWrapStyleWord(true);

        detailsArea.setBackground(BACKGROUND);
        detailsArea.setForeground(TEXT);

        detailsArea.setCaretColor(BLUE);

        detailsArea.setFont(
                new Font("Consolas", Font.PLAIN, 13)
        );

        detailsArea.setBorder(
                BorderFactory.createEmptyBorder(12, 12, 12, 12)
        );

        detailsArea.setText(
                "Select a packet from the table."
        );

        JScrollPane detailsScroll = new JScrollPane(
                detailsArea
        );

        detailsScroll.setBorder(
                BorderFactory.createLineBorder(BORDER)
        );

        detailsScroll.getViewport().setBackground(BACKGROUND);

        detailsPanel.add(detailsTitle, BorderLayout.NORTH);
        detailsPanel.add(detailsScroll, BorderLayout.CENTER);

        // ================= CONTENT PANEL =================

        JPanel contentPanel = new JPanel(
                new BorderLayout(8, 0)
        );

        contentPanel.setBackground(BACKGROUND);

        contentPanel.add(tablePanel, BorderLayout.CENTER);
        contentPanel.add(detailsPanel, BorderLayout.EAST);

        mainPanel.add(contentPanel, BorderLayout.CENTER);

        add(mainPanel, BorderLayout.CENTER);

        // ================= BUTTON ACTIONS =================

        refreshButton.addActionListener(
                e -> loadInterfaces()
        );

        startButton.addActionListener(
                e -> startCapture()
        );

        stopButton.addActionListener(
                e -> stopCapture()
        );

        packetTable.getSelectionModel()
                .addListSelectionListener(e -> {
                    if (!e.getValueIsAdjusting()) {
                        showPacketDetails();
                    }
                });

        // Explicit mouse handler makes row-click details reliable.
        packetTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseReleased(MouseEvent e) {
                int viewRow = packetTable.rowAtPoint(e.getPoint());
                if (viewRow >= 0) {
                    packetTable.setRowSelectionInterval(viewRow, viewRow);
                    showPacketDetails();
                }
            }
        });
    }

    // ================= STATISTICS CARD =================

    private JPanel createStatCard(
            String heading,
            JLabel value,
            Color accent) {

        JPanel card = new JPanel(
                new BorderLayout(5, 6)
        );

        card.setBackground(CARD);

        card.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(
                                3, 0, 0, 0, accent
                        ),
                        BorderFactory.createCompoundBorder(
                                BorderFactory.createLineBorder(BORDER),
                                BorderFactory.createEmptyBorder(
                                        8, 12, 8, 12
                                )
                        )
                )
        );

        JLabel name = new JLabel(heading);

        name.setForeground(MUTED);

        name.setFont(
                new Font("Segoe UI", Font.BOLD, 10)
        );

        value.setForeground(TEXT);

        value.setFont(
                new Font("Segoe UI", Font.BOLD, 25)
        );

        card.add(name, BorderLayout.NORTH);
        card.add(value, BorderLayout.CENTER);

        return card;
    }

    // ================= BUTTON STYLE =================

    private void styleButton(
            JButton button,
            Color color) {

        button.setBackground(color);
        button.setForeground(Color.WHITE);

        button.setFocusPainted(false);
        button.setBorderPainted(false);
        button.setOpaque(true);

        button.setFont(
                new Font("Segoe UI Symbol", Font.BOLD, 13)
        );

        button.setCursor(
                new Cursor(Cursor.HAND_CURSOR)
        );

        button.setPreferredSize(
                new Dimension(145, 36)
        );

        button.setBorder(
                BorderFactory.createEmptyBorder(5, 10, 5, 10)
        );
    }

    // ================= LOAD INTERFACES =================

    private void loadInterfaces() {

        if (captureService.isRunning()) {
            JOptionPane.showMessageDialog(
                    this,
                    "Stop capture before refreshing interfaces."
            );
            return;
        }

        interfaceBox.removeAllItems();

        try {

            List<PcapNetworkInterface> devices =
                    LiveCaptureService.getDevices();

            if (devices == null || devices.isEmpty()) {

                statusLabel.setText("● NO INTERFACES FOUND");
                statusLabel.setForeground(RED);

                return;
            }

            for (PcapNetworkInterface device : devices) {
                interfaceBox.addItem(device);
            }

            interfaceBox.setRenderer(
                    new DefaultListCellRenderer() {

                        @Override
                        public Component getListCellRendererComponent(
                                JList<?> list,
                                Object value,
                                int index,
                                boolean selected,
                                boolean focused) {

                            super.getListCellRendererComponent(
                                    list,
                                    value,
                                    index,
                                    selected,
                                    focused
                            );

                            setBackground(
                                    selected ? PANEL : CARD
                            );

                            setForeground(
                                    selected ? CYAN : TEXT
                            );

                            if (value instanceof PcapNetworkInterface) {

                                PcapNetworkInterface device =
                                        (PcapNetworkInterface) value;

                                String description =
                                        device.getDescription();

                                if (description == null ||
                                        description.isBlank()) {

                                    description = device.getName();
                                }

                                setText(description);
                            }

                            return this;
                        }
                    }
            );

            statusLabel.setText("● READY");
            statusLabel.setForeground(GREEN);

        } catch (Exception e) {

            JOptionPane.showMessageDialog(
                    this,
                    "Unable to load network interfaces:\n"
                            + e.getMessage(),
                    "Interface Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    // ================= START CAPTURE =================

    private void startCapture() {

        PcapNetworkInterface device =
                (PcapNetworkInterface)
                        interfaceBox.getSelectedItem();

        if (device == null) {

            JOptionPane.showMessageDialog(
                    this,
                    "Please select a network interface."
            );

            return;
        }

        resetStatistics();

        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        interfaceBox.setEnabled(false);

        statusLabel.setText("● CAPTURING");
        statusLabel.setForeground(GREEN);

        captureService.startCapture(
                device,

                info -> SwingUtilities.invokeLater(
                        () -> addPacket(info)
                ),

                error -> SwingUtilities.invokeLater(() -> {

                    statusLabel.setText("● CAPTURE ERROR");
                    statusLabel.setForeground(RED);

                    JOptionPane.showMessageDialog(
                            this,
                            error,
                            "Capture Error",
                            JOptionPane.ERROR_MESSAGE
                    );

                    updateCaptureButtons();
                })
        );
    }

    // ================= STOP CAPTURE =================

    private void stopCapture() {

        captureService.stopCapture();

        statusLabel.setText("● STOPPED");
        statusLabel.setForeground(RED);

        updateCaptureButtons();
    }

    private void updateCaptureButtons() {

        startButton.setEnabled(true);
        stopButton.setEnabled(false);
        interfaceBox.setEnabled(true);
    }

    // ================= RESET STATISTICS =================

    private void resetStatistics() {

        totalPackets = 0;
        tcpPackets = 0;
        udpPackets = 0;
        otherPackets = 0;
        totalBytes = 0;

        tableModel.setRowCount(0);
        packetTable.clearSelection();

        totalLabel.setText("0");
        tcpLabel.setText("0");
        udpLabel.setText("0");
        otherLabel.setText("0");
        bytesLabel.setText("0 B");

        detailsArea.setText(
                "Select a packet from the table."
        );
    }

    // ================= ADD PACKET =================

    private void addPacket(
            LiveCaptureService.PacketInfo info) {

        totalPackets++;
        totalBytes += info.size;

        switch (info.protocol) {

            case "TCP":
                tcpPackets++;
                break;

            case "UDP":
                udpPackets++;
                break;

            default:
                otherPackets++;
                break;
        }

        totalLabel.setText(
                String.valueOf(totalPackets)
        );

        tcpLabel.setText(
                String.valueOf(tcpPackets)
        );

        udpLabel.setText(
                String.valueOf(udpPackets)
        );

        otherLabel.setText(
                String.valueOf(otherPackets)
        );

        bytesLabel.setText(
                formatBytes(totalBytes)
        );

        tableModel.addRow(new Object[]{

                totalPackets,

                info.sourceIP,

                info.sourcePort == 0
                        ? "N/A" : info.sourcePort,

                info.destinationIP,

                info.destinationPort == 0
                        ? "N/A" : info.destinationPort,

                info.protocol,

                info.application,

                info.size,

                info.captureTime
        });

        // Keep latest 1000 packets.

        if (tableModel.getRowCount() > 1000) {
            tableModel.removeRow(0);
        }

        int lastRow = tableModel.getRowCount() - 1;

        if (lastRow >= 0) {

            packetTable.scrollRectToVisible(
                    packetTable.getCellRect(
                            lastRow, 0, true
                    )
            );
        }
    }

    // ================= FORMAT BYTES =================

    private String formatBytes(long bytes) {

        if (bytes < 1024) {
            return bytes + " B";
        }

        if (bytes < 1024 * 1024) {

            return String.format(
                    "%.2f KB",
                    bytes / 1024.0
            );
        }

        return String.format(
                "%.2f MB",
                bytes / (1024.0 * 1024.0)
        );
    }

    // ================= PACKET DETAILS =================

    private void showPacketDetails() {

        int viewRow = packetTable.getSelectedRow();

        if (viewRow < 0) {
            detailsArea.setText("Select a packet from the table to view its details.");
            return;
        }

        int row = packetTable.convertRowIndexToModel(viewRow);

        if (row < 0 || row >= tableModel.getRowCount()) {
            detailsArea.setText("The selected packet is no longer available.");
            return;
        }

        String packetNo = String.valueOf(tableModel.getValueAt(row, 0));
        String sourceIP = String.valueOf(tableModel.getValueAt(row, 1));
        String sourcePort = String.valueOf(tableModel.getValueAt(row, 2));
        String destinationIP = String.valueOf(tableModel.getValueAt(row, 3));
        String destinationPort = String.valueOf(tableModel.getValueAt(row, 4));
        String protocol = String.valueOf(tableModel.getValueAt(row, 5));
        String application = String.valueOf(tableModel.getValueAt(row, 6));
        String size = String.valueOf(tableModel.getValueAt(row, 7));
        String captureTime = String.valueOf(tableModel.getValueAt(row, 8));

        detailsArea.setText(
                "PACKET #" + packetNo + "\n" +
                "────────────────────────────\n\n" +
                "SOURCE\n" +
                "IP Address : " + sourceIP + "\n" +
                "Port       : " + sourcePort + "\n\n" +
                "DESTINATION\n" +
                "IP Address : " + destinationIP + "\n" +
                "Port       : " + destinationPort + "\n\n" +
                "NETWORK\n" +
                "Protocol   : " + protocol + "\n" +
                "Application: " + application + "\n\n" +
                "PACKET SIZE\n" +
                size + " Bytes\n\n" +
                "CAPTURE TIME\n" +
                captureTime
        );

        detailsArea.setCaretPosition(0);
    }

    // ================= MAIN METHOD =================

    public static void main(String[] args) {

        SwingUtilities.invokeLater(() -> {

            try {

                UIManager.setLookAndFeel(
                        UIManager.getSystemLookAndFeelClassName()
                );

            } catch (Exception ignored) {
            }

            PacketAnalyzerGUI gui =
                    new PacketAnalyzerGUI();

            gui.setVisible(true);
        });
    }
}
