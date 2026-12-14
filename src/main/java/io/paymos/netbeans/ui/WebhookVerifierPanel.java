package io.paymos.netbeans.ui;

import io.paymos.netbeans.core.PaymosCatalog;
import io.paymos.netbeans.core.PaymosJson;
import io.paymos.netbeans.core.PaymosWebhookVerifier;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.UIManager;

/**
 * Offline {@code X-Webhook-Signature} verification and event-inspection tab.
 */
final class WebhookVerifierPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final Color OK_COLOR = new Color(0x1B, 0x7A, 0x3E);
    private static final Color ERR_COLOR = new Color(0xB4, 0x23, 0x18);

    private static final String SAMPLE_BODY =
            "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}";
    private static final String SAMPLE_HEADER =
            "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
                    + "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    private static final String SAMPLE_SECRET = "whsec_test_secret";

    private final JPasswordField primarySecretField;
    private final JPasswordField secondarySecretField;
    private final JTextField signatureHeaderField;
    private final JTextField toleranceField;
    private final JTextField nowOverrideField;
    private final JTextArea rawBodyArea;
    private final JLabel statusLabel;
    private final JTextArea resultArea;

    WebhookVerifierPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JLabel banner = new JLabel(
                "Offline verification (" + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER
                        + ") — secrets stay in transient IDE memory and are never transmitted or saved.");
        banner.setFont(banner.getFont().deriveFont(Font.BOLD));
        add(banner, BorderLayout.NORTH);

        JPanel formPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        primarySecretField = new JPasswordField();
        primarySecretField.setToolTipText("Primary webhook signing secret (whsec_...).");
        secondarySecretField = new JPasswordField();
        secondarySecretField.setToolTipText("Optional previous/next signing secret during secret rotation.");
        signatureHeaderField = new JTextField();
        signatureHeaderField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        signatureHeaderField.setToolTipText("Format: t=<unix>,v1=<64-lower-hex>[,v1=<64-lower-hex>]");

        toleranceField = new JTextField(Long.toString(PaymosWebhookVerifier.DEFAULT_TOLERANCE_SECONDS), 8);
        nowOverrideField = new JTextField("", 12);
        nowOverrideField.setToolTipText("Leave blank to use current UTC epoch seconds, or enter a fixed Unix timestamp.");

        addRow(formPanel, gbc, 0, "Signing Secret:", primarySecretField);
        addRow(formPanel, gbc, 1, "Rotation Secret (opt.):", secondarySecretField);
        addRow(formPanel, gbc, 2, PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + ":", signatureHeaderField);

        JPanel timingRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        timingRow.add(new JLabel("Tolerance (s):"));
        timingRow.add(toleranceField);
        timingRow.add(new JLabel("Fixed Now (Unix s, optional):"));
        timingRow.add(nowOverrideField);
        addRow(formPanel, gbc, 3, "Replay Window:", timingRow);

        rawBodyArea = new JTextArea(7, 60);
        rawBodyArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        rawBodyArea.setLineWrap(false);
        JScrollPane bodyScroll = new JScrollPane(rawBodyArea);
        bodyScroll.setBorder(BorderFactory.createTitledBorder("Raw UTF-8 Webhook Body (exact bytes)"));

        JPanel buttonBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JButton verifyBtn = new JButton("Verify Signature");
        JButton generateBtn = new JButton("Generate Test Header");
        JButton copyHeaderBtn = new JButton("Copy Header");
        JButton sampleBtn = new JButton("Load Sample");
        JButton clearBtn = new JButton("Clear & Wipe Secrets");
        buttonBar.add(verifyBtn);
        buttonBar.add(generateBtn);
        buttonBar.add(copyHeaderBtn);
        buttonBar.add(sampleBtn);
        buttonBar.add(clearBtn);

        JPanel topSection = new JPanel(new BorderLayout(6, 6));
        topSection.add(formPanel, BorderLayout.NORTH);
        topSection.add(bodyScroll, BorderLayout.CENTER);
        topSection.add(buttonBar, BorderLayout.SOUTH);

        statusLabel = new JLabel("Ready to verify Paymos webhooks offline.");
        statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 2, 4, 2));

        resultArea = new JTextArea(8, 60);
        resultArea.setEditable(false);
        resultArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        resultArea.setLineWrap(true);
        resultArea.setWrapStyleWord(true);
        JScrollPane resultScroll = new JScrollPane(resultArea);
        resultScroll.setBorder(BorderFactory.createTitledBorder("Verification Result & Parsed Event Fields"));

        JPanel bottomSection = new JPanel(new BorderLayout(4, 4));
        bottomSection.add(statusLabel, BorderLayout.NORTH);
        bottomSection.add(resultScroll, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, topSection, bottomSection);
        split.setResizeWeight(0.55);
        add(split, BorderLayout.CENTER);

        verifyBtn.addActionListener(e -> runVerify());
        generateBtn.addActionListener(e -> runGenerateHeader());
        copyHeaderBtn.addActionListener(e -> copyToClipboard(signatureHeaderField.getText()));
        sampleBtn.addActionListener(e -> loadSample());
        clearBtn.addActionListener(e -> clearAll());
    }

    /** Clears password fields from transient memory when closing the TopComponent. */
    void clearSensitiveFields() {
        primarySecretField.setText("");
        secondarySecretField.setText("");
    }

    private void clearAll() {
        clearSensitiveFields();
        signatureHeaderField.setText("");
        nowOverrideField.setText("");
        toleranceField.setText(Long.toString(PaymosWebhookVerifier.DEFAULT_TOLERANCE_SECONDS));
        rawBodyArea.setText("");
        resultArea.setText("");
        statusLabel.setForeground(defaultForeground());
        statusLabel.setText("Cleared all inputs and wiped signing secrets from memory.");
    }

    private void loadSample() {
        primarySecretField.setText(SAMPLE_SECRET);
        secondarySecretField.setText("");
        signatureHeaderField.setText(SAMPLE_HEADER);
        toleranceField.setText("300");
        nowOverrideField.setText("1700000000");
        rawBodyArea.setText(SAMPLE_BODY);
        statusLabel.setForeground(defaultForeground());
        statusLabel.setText("Loaded canonical dual-v1 webhook sample. Click Verify Signature.");
    }

    private void runVerify() {
        char[] primaryChars = primarySecretField.getPassword();
        char[] secondaryChars = secondarySecretField.getPassword();
        try {
            List<String> secrets = new ArrayList<>();
            if (primaryChars.length > 0) {
                secrets.add(new String(primaryChars));
            }
            if (secondaryChars.length > 0) {
                secrets.add(new String(secondaryChars));
            }

            long tolerance;
            try {
                tolerance = Long.parseLong(toleranceField.getText().trim());
            } catch (NumberFormatException ex) {
                setError("Tolerance must be a valid integer number of seconds.", "");
                return;
            }

            long nowSeconds;
            String nowText = nowOverrideField.getText().trim();
            if (nowText.isEmpty()) {
                nowSeconds = Instant.now().getEpochSecond();
            } else {
                try {
                    nowSeconds = Long.parseLong(nowText);
                } catch (NumberFormatException ex) {
                    setError("Fixed Now timestamp must be a valid Unix epoch integer.", "");
                    return;
                }
            }

            byte[] rawBody = rawBodyArea.getText().getBytes(StandardCharsets.UTF_8);
            PaymosWebhookVerifier.VerificationResult result = PaymosWebhookVerifier.verify(
                    secrets,
                    signatureHeaderField.getText(),
                    rawBody,
                    nowSeconds,
                    tolerance
            );

            if (result.valid()) {
                statusLabel.setForeground(OK_COLOR);
                statusLabel.setText("VALID — " + result.message());
                resultArea.setText(formatVerifiedOutput(result, nowSeconds));
            } else {
                setError("INVALID (" + result.reason() + ") — " + result.message(),
                        "Header: " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + "\n"
                                + "Reason: " + result.reason() + "\n"
                                + "Detail: " + result.message());
            }
            resultArea.setCaretPosition(0);
        } finally {
            Arrays.fill(primaryChars, '\0');
            Arrays.fill(secondaryChars, '\0');
        }
    }

    private void runGenerateHeader() {
        char[] primaryChars = primarySecretField.getPassword();
        char[] secondaryChars = secondarySecretField.getPassword();
        try {
            if (primaryChars.length == 0) {
                setError("Enter a primary signing secret to generate a test header.", "");
                return;
            }
            long timestamp;
            String nowText = nowOverrideField.getText().trim();
            if (nowText.isEmpty()) {
                timestamp = Instant.now().getEpochSecond();
            } else {
                try {
                    timestamp = Long.parseLong(nowText);
                } catch (NumberFormatException ex) {
                    setError("Fixed Now timestamp must be a valid Unix epoch integer.", "");
                    return;
                }
            }

            byte[] rawBody = rawBodyArea.getText().getBytes(StandardCharsets.UTF_8);
            String primary = new String(primaryChars);
            String header;
            if (secondaryChars.length > 0) {
                header = PaymosWebhookVerifier.generateRotatedHeader(
                        primary, new String(secondaryChars), rawBody, timestamp);
            } else {
                header = PaymosWebhookVerifier.generateHeader(primary, rawBody, timestamp);
            }
            signatureHeaderField.setText(header);
            statusLabel.setForeground(OK_COLOR);
            statusLabel.setText("Generated test " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " header (t=" + timestamp + ").");
        } catch (IllegalArgumentException ex) {
            setError("Unable to generate test header: " + ex.getLocalizedMessage(), "");
        } finally {
            Arrays.fill(primaryChars, '\0');
            Arrays.fill(secondaryChars, '\0');
        }
    }

    private static String formatVerifiedOutput(PaymosWebhookVerifier.VerificationResult result, long nowSeconds) {
        StringBuilder sb = new StringBuilder();
        sb.append("Status:            VALID\n");
        sb.append("Header Timestamp:  ").append(result.timestamp()).append('\n');
        sb.append("Clock Delta (s):   ").append(nowSeconds - result.timestamp()).append('\n');
        sb.append("Matched Secret:    #").append(result.matchedSecretIndex() + 1).append('\n');
        sb.append("Matched v1 Index:  #").append(result.matchedSignatureIndex() + 1).append('\n');
        PaymosWebhookVerifier.ParsedEvent event = result.event();
        if (event != null) {
            sb.append("\n--- Parsed Paymos Event Envelope ---\n");
            sb.append("event_id:          ").append(event.eventId()).append('\n');
            sb.append("event_type:        ").append(event.eventType()).append('\n');
            sb.append("version:           ").append(event.version()).append('\n');
            sb.append("occurred_at:       ").append(event.occurredAt()).append('\n');
            sb.append("\ndata:\n").append(PaymosJson.prettyPrint(event.data()));
        } else {
            sb.append("\nNote: Signature matched raw bytes, but payload is not a canonical Paymos JSON event envelope.");
        }
        return sb.toString();
    }

    private void setError(String status, String body) {
        statusLabel.setForeground(ERR_COLOR);
        statusLabel.setText(status);
        if (!body.isEmpty()) {
            resultArea.setText(body);
        }
    }

    private static void copyToClipboard(String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
    }

    private static Color defaultForeground() {
        Color c = UIManager.getColor("Label.foreground");
        return c != null ? c : Color.DARK_GRAY;
    }

    private static void addRow(JPanel panel, GridBagConstraints gbc, int row, String label, java.awt.Component comp) {
        gbc.gridy = row;
        gbc.gridx = 0;
        gbc.weightx = 0.0;
        panel.add(new JLabel(label), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1.0;
        panel.add(comp, gbc);
    }
}
