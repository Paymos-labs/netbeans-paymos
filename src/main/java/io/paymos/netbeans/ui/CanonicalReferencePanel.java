package io.paymos.netbeans.ui;

import io.paymos.netbeans.core.PaymosCatalog;
import io.paymos.netbeans.core.PaymosSecurity;
import java.awt.BorderLayout;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.net.MalformedURLException;
import java.net.URI;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.table.DefaultTableModel;
import org.openide.DialogDisplayer;
import org.openide.NotifyDescriptor;
import org.openide.awt.HtmlBrowser;
import org.openide.util.ImageUtilities;

/**
 * Canonical Paymos product, asset, network, pricing, and verified documentation reference tab.
 */
final class CanonicalReferencePanel extends JPanel {

    private static final long serialVersionUID = 1L;

    CanonicalReferencePanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel content = new JPanel();
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));

        // Header with brand icon
        JPanel header = new JPanel(new BorderLayout(10, 4));
        header.setAlignmentX(LEFT_ALIGNMENT);
        ImageIcon icon = ImageUtilities.loadImageIcon("io/paymos/netbeans/icons/paymos-24.png", false);
        JLabel title = new JLabel("Paymos Crypto Payments — Canonical Reference", icon, JLabel.LEFT);
        title.setFont(title.getFont().deriveFont(Font.BOLD, 14f));
        header.add(title, BorderLayout.NORTH);

        JTextArea summaryArea = new JTextArea(PaymosCatalog.PRODUCT_SUMMARY);
        summaryArea.setEditable(false);
        summaryArea.setLineWrap(true);
        summaryArea.setWrapStyleWord(true);
        summaryArea.setOpaque(false);
        summaryArea.setBorder(BorderFactory.createEmptyBorder(4, 0, 4, 0));
        header.add(summaryArea, BorderLayout.CENTER);
        content.add(header);
        content.add(Box.createVerticalStrut(8));

        // Supported assets table (4 stablecoins + 1 gold-backed asset)
        DefaultTableModel assetsModel = new DefaultTableModel(
                new Object[]{"Asset", "Category", "Invoice Decimals", "Description"}, 0) {
            private static final long serialVersionUID = 1L;

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        for (PaymosCatalog.SupportedAsset asset : PaymosCatalog.SUPPORTED_ASSETS) {
            assetsModel.addRow(new Object[]{
                    asset.symbol(), asset.category(), asset.invoiceDecimals(), asset.description()
            });
        }
        JTable assetsTable = new JTable(assetsModel);
        assetsTable.setFillsViewportHeight(true);
        JScrollPane assetsScroll = new JScrollPane(assetsTable);
        assetsScroll.setBorder(BorderFactory.createTitledBorder(
                "5 Supported Assets — 4 Stablecoins (USDT, USDC, USD1, DAI) and Gold-Backed XAUT"));
        assetsScroll.setPreferredSize(new Dimension(600, 140));
        assetsScroll.setAlignmentX(LEFT_ALIGNMENT);
        content.add(assetsScroll);
        content.add(Box.createVerticalStrut(8));

        // Supported networks table (13 deposit / 11 withdrawal)
        DefaultTableModel networksModel = new DefaultTableModel(
                new Object[]{"Network Code", "Network", "Deposits", "Withdrawals"}, 0) {
            private static final long serialVersionUID = 1L;

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        for (PaymosCatalog.SupportedNetwork net : PaymosCatalog.SUPPORTED_NETWORKS) {
            networksModel.addRow(new Object[]{
                    net.code(),
                    net.displayName(),
                    net.depositsEnabled() ? "Enabled" : "Disabled",
                    net.withdrawalLabel()
            });
        }
        JTable networksTable = new JTable(networksModel);
        networksTable.setFillsViewportHeight(true);
        JScrollPane networksScroll = new JScrollPane(networksTable);
        networksScroll.setBorder(BorderFactory.createTitledBorder(
                "13 Mainnet Deposit Networks (11 Withdrawal Networks; NEAR and SUI Deposit-Only)"));
        networksScroll.setPreferredSize(new Dimension(600, 250));
        networksScroll.setAlignmentX(LEFT_ALIGNMENT);
        content.add(networksScroll);
        content.add(Box.createVerticalStrut(8));

        // Documentation links
        JPanel linksPanel = new JPanel(new GridLayout(0, 2, 8, 6));
        linksPanel.setBorder(BorderFactory.createTitledBorder("Official Paymos Documentation"));
        linksPanel.setAlignmentX(LEFT_ALIGNMENT);
        for (PaymosCatalog.DocLink link : PaymosCatalog.DOC_LINKS) {
            JButton btn = new JButton(link.title() + " — " + link.url());
            btn.setHorizontalAlignment(JButton.LEFT);
            btn.setToolTipText(link.summary());
            btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            btn.addActionListener(e -> openUrl(link.url()));
            linksPanel.add(btn);
        }
        content.add(linksPanel);
        content.add(Box.createVerticalStrut(8));

        // Quick MCP helper bar
        JPanel mcpBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        mcpBar.setBorder(BorderFactory.createTitledBorder("Merchant Dashboard & Remote MCP"));
        mcpBar.setAlignmentX(LEFT_ALIGNMENT);
        JButton dashboardBtn = new JButton("Open Merchant Dashboard (" + PaymosCatalog.DASHBOARD_URL + ")");
        dashboardBtn.addActionListener(e -> openUrl(PaymosCatalog.DASHBOARD_URL));
        JButton copyMcpBtn = new JButton("Copy Remote MCP JSON");
        copyMcpBtn.setToolTipText("Copies OAuth 2.1 Streamable HTTP MCP config for " + PaymosCatalog.REMOTE_MCP_URL);
        JLabel copiedStatus = new JLabel("");
        copyMcpBtn.addActionListener(e -> {
            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(PaymosCatalog.remoteMcpConfigJson()), null);
            copiedStatus.setText("Copied MCP config for " + PaymosCatalog.REMOTE_MCP_URL);
        });
        mcpBar.add(dashboardBtn);
        mcpBar.add(copyMcpBtn);
        mcpBar.add(copiedStatus);
        content.add(mcpBar);

        JScrollPane outerScroll = new JScrollPane(content);
        outerScroll.setBorder(BorderFactory.createEmptyBorder());
        outerScroll.getVerticalScrollBar().setUnitIncrement(16);
        add(outerScroll, BorderLayout.CENTER);
    }

    private static void openUrl(String url) {
        try {
            URI safe = PaymosSecurity.validatePaymosHttpsUrl(url);
            HtmlBrowser.URLDisplayer.getDefault().showURL(safe.toURL());
        } catch (IllegalArgumentException | MalformedURLException ex) {
            DialogDisplayer.getDefault().notifyLater(
                    new NotifyDescriptor.Message("Unable to open documentation URL.",
                            NotifyDescriptor.WARNING_MESSAGE));
        }
    }
}
