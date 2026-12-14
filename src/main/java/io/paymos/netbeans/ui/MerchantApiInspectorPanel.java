package io.paymos.netbeans.ui;

import io.paymos.netbeans.core.PaymosApiClient;
import io.paymos.netbeans.core.PaymosCatalog;
import io.paymos.netbeans.core.PaymosJson;
import io.paymos.netbeans.core.PaymosSecurity;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.net.MalformedURLException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import org.openide.DialogDisplayer;
import org.openide.NotifyDescriptor;
import org.openide.awt.HtmlBrowser;

/**
 * Off-EDT Merchant API Inspector tab targeting {@value PaymosCatalog#DEFAULT_API_BASE_URL}.
 *
 * <p>Live vs Sandbox is determined purely by the API key prefix ({@code pk_live_*}, {@code pk_test_*},
 * {@code rk_live_*}, {@code rk_test_*}). Secrets are held strictly in transient Swing memory, never
 * written to preferences or disk, and redacted from all error views.
 */
final class MerchantApiInspectorPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final Color OK_COLOR = new Color(0x1B, 0x7A, 0x3E);
    private static final Color ERR_COLOR = new Color(0xB4, 0x23, 0x18);

    private enum Operation {
        GET_TIME("GET /v1/time — Server Time & Clock Skew"),
        CREATE_INVOICE("POST /v1/invoices — Create Invoice"),
        LIST_INVOICES("GET /v1/invoices — List Invoices"),
        GET_INVOICE("GET /v1/invoices/{id} — Get Invoice"),
        CANCEL_INVOICE("POST /v1/invoices/{id}/cancel — Cancel Invoice"),
        GET_BALANCES("GET /v1/balances — Available Balances (Payout Key)");

        private final String label;

        Operation(String label) {
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private record InspectorOutcome(
            boolean success,
            String statusSummary,
            String bodyText,
            URI validatedCheckoutUrl
    ) {
    }

    private final JPasswordField apiKeyField;
    private final JPasswordField apiSecretField;
    private final JLabel keyClassificationLabel;
    private final JComboBox<Operation> operationCombo;
    private final CardLayout paramCardLayout;
    private final JPanel paramCardPanel;

    // POST /v1/invoices fields
    private final JTextField createProjectIdField;
    private final JTextField createAmountField;
    private final JComboBox<String> createCurrencyCombo;
    private final JTextField createExternalOrderField;

    // GET /v1/invoices fields
    private final JTextField listLimitField;
    private final JTextField listStatusField;
    private final JTextField listProjectIdField;
    private final JTextField listCursorField;

    // GET /v1/invoices/{id} field
    private final JTextField getInvoiceIdField;

    // POST /v1/invoices/{id}/cancel fields
    private final JTextField cancelInvoiceIdField;
    private final JTextField cancelReasonField;

    private final JButton sendButton;
    private final JButton cancelButton;
    private final JButton openCheckoutButton;
    private final JButton copyJsonButton;
    private final JLabel statusLabel;
    private final JTextArea responseArea;

    private transient SwingWorker<InspectorOutcome, Void> activeWorker;
    private URI currentCheckoutUrl;

    MerchantApiInspectorPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JLabel hostBanner = new JLabel(
                "Host: " + PaymosCatalog.DEFAULT_API_BASE_URL
                        + " (HTTPS only — Live or Sandbox selected by key prefix; credentials are never persisted to disk)");
        hostBanner.setFont(hostBanner.getFont().deriveFont(Font.BOLD));
        add(hostBanner, BorderLayout.NORTH);

        JPanel credPanel = new JPanel(new GridBagLayout());
        credPanel.setBorder(BorderFactory.createTitledBorder("Session Credentials (Transient Memory Only)"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        apiKeyField = new JPasswordField();
        apiKeyField.setToolTipText("Payment key (pk_live_* / pk_test_*) or Payout key (rk_live_* / rk_test_*).");
        apiSecretField = new JPasswordField();
        apiSecretField.setToolTipText("Matching Paymos API secret (never saved to preferences or disk).");
        keyClassificationLabel = new JLabel("Enter pk_live_*, pk_test_*, rk_live_*, or rk_test_* key.");

        addRow(credPanel, gbc, 0, "API Key:", apiKeyField);
        addRow(credPanel, gbc, 1, "API Secret:", apiSecretField);

        JPanel keyMetaRow = new JPanel(new BorderLayout(8, 0));
        keyMetaRow.add(keyClassificationLabel, BorderLayout.CENTER);
        JButton clearCredsBtn = new JButton("Clear Credentials");
        clearCredsBtn.addActionListener(e -> cancelAndClearSensitiveFields());
        keyMetaRow.add(clearCredsBtn, BorderLayout.EAST);
        addRow(credPanel, gbc, 2, "Key Status:", keyMetaRow);

        apiKeyField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                updateKeyClassification();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                updateKeyClassification();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                updateKeyClassification();
            }
        });

        operationCombo = new JComboBox<>(Operation.values());
        paramCardLayout = new CardLayout();
        paramCardPanel = new JPanel(paramCardLayout);
        paramCardPanel.setBorder(BorderFactory.createTitledBorder("Request Parameters"));

        // 1. GET /v1/time
        JPanel timeCard = new JPanel(new FlowLayout(FlowLayout.LEFT));
        timeCard.add(new JLabel("Fetches authenticated server_time (Unix seconds) and checks local clock skew."));
        paramCardPanel.add(timeCard, Operation.GET_TIME.name());

        // 2. POST /v1/invoices
        createProjectIdField = new JTextField(20);
        createAmountField = new JTextField("25.00", 12);
        List<String> currencies = new ArrayList<>();
        currencies.addAll(PaymosCatalog.FIAT_CURRENCIES.keySet());
        for (PaymosCatalog.SupportedAsset asset : PaymosCatalog.SUPPORTED_ASSETS) {
            currencies.add(asset.symbol());
        }
        createCurrencyCombo = new JComboBox<>(currencies.toArray(new String[0]));
        createExternalOrderField = new JTextField(20);
        JPanel createCard = new JPanel(new GridBagLayout());
        GridBagConstraints cGbc = new GridBagConstraints();
        cGbc.insets = new Insets(3, 4, 3, 4);
        cGbc.fill = GridBagConstraints.HORIZONTAL;
        addRow(createCard, cGbc, 0, "Project ID:", createProjectIdField);
        addRow(createCard, cGbc, 1, "Amount:", createAmountField);
        addRow(createCard, cGbc, 2, "Currency (45 fiat / 5 crypto):", createCurrencyCombo);
        addRow(createCard, cGbc, 3, "External Order ID:", createExternalOrderField);
        paramCardPanel.add(createCard, Operation.CREATE_INVOICE.name());

        // 3. GET /v1/invoices
        listLimitField = new JTextField("20", 8);
        listStatusField = new JTextField(20);
        listStatusField.setToolTipText("Optional comma-separated statuses, e.g. paid,paid_over");
        listProjectIdField = new JTextField(20);
        listCursorField = new JTextField(20);
        JPanel listCard = new JPanel(new GridBagLayout());
        GridBagConstraints lGbc = new GridBagConstraints();
        lGbc.insets = new Insets(3, 4, 3, 4);
        lGbc.fill = GridBagConstraints.HORIZONTAL;
        addRow(listCard, lGbc, 0, "Limit (1-100):", listLimitField);
        addRow(listCard, lGbc, 1, "Status filter (opt.):", listStatusField);
        addRow(listCard, lGbc, 2, "Project ID (opt.):", listProjectIdField);
        addRow(listCard, lGbc, 3, "Cursor (opt.):", listCursorField);
        paramCardPanel.add(listCard, Operation.LIST_INVOICES.name());

        // 4. GET /v1/invoices/{id}
        getInvoiceIdField = new JTextField(28);
        JPanel getCard = new JPanel(new GridBagLayout());
        GridBagConstraints gGbc = new GridBagConstraints();
        gGbc.insets = new Insets(3, 4, 3, 4);
        gGbc.fill = GridBagConstraints.HORIZONTAL;
        addRow(getCard, gGbc, 0, "Invoice ID:", getInvoiceIdField);
        paramCardPanel.add(getCard, Operation.GET_INVOICE.name());

        // 5. POST /v1/invoices/{id}/cancel
        cancelInvoiceIdField = new JTextField(28);
        cancelReasonField = new JTextField(28);
        cancelReasonField.setToolTipText("Required cancellation reason (1-500 chars) sent as {\"reason\":...}.");
        JPanel cancelCard = new JPanel(new GridBagLayout());
        GridBagConstraints xGbc = new GridBagConstraints();
        xGbc.insets = new Insets(3, 4, 3, 4);
        xGbc.fill = GridBagConstraints.HORIZONTAL;
        addRow(cancelCard, xGbc, 0, "Invoice ID:", cancelInvoiceIdField);
        addRow(cancelCard, xGbc, 1, "Reason:", cancelReasonField);
        paramCardPanel.add(cancelCard, Operation.CANCEL_INVOICE.name());

        // 6. GET /v1/balances
        JPanel balanceCard = new JPanel(new FlowLayout(FlowLayout.LEFT));
        balanceCard.add(new JLabel("Requires a Payout key (rk_live_* or rk_test_*). Returns available balances per asset."));
        paramCardPanel.add(balanceCard, Operation.GET_BALANCES.name());

        operationCombo.addActionListener(e -> {
            Operation selected = (Operation) operationCombo.getSelectedItem();
            if (selected != null) {
                paramCardLayout.show(paramCardPanel, selected.name());
            }
        });

        JPanel opBar = new JPanel(new BorderLayout(8, 0));
        opBar.add(new JLabel("Endpoint:"), BorderLayout.WEST);
        opBar.add(operationCombo, BorderLayout.CENTER);

        sendButton = new JButton("Send Request");
        cancelButton = new JButton("Cancel");
        cancelButton.setEnabled(false);
        openCheckoutButton = new JButton("Open Validated Checkout URL");
        openCheckoutButton.setEnabled(false);
        copyJsonButton = new JButton("Copy Response");

        JPanel actionsRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        actionsRow.add(sendButton);
        actionsRow.add(cancelButton);
        actionsRow.add(openCheckoutButton);
        actionsRow.add(copyJsonButton);

        JPanel requestPanel = new JPanel(new BorderLayout(6, 6));
        requestPanel.add(credPanel, BorderLayout.NORTH);
        JPanel middleReq = new JPanel(new BorderLayout(6, 6));
        middleReq.add(opBar, BorderLayout.NORTH);
        middleReq.add(paramCardPanel, BorderLayout.CENTER);
        middleReq.add(actionsRow, BorderLayout.SOUTH);
        requestPanel.add(middleReq, BorderLayout.CENTER);

        statusLabel = new JLabel("Ready.");
        statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 2, 4, 2));

        responseArea = new JTextArea(10, 60);
        responseArea.setEditable(false);
        responseArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        responseArea.setLineWrap(true);
        responseArea.setWrapStyleWord(true);
        JScrollPane responseScroll = new JScrollPane(responseArea);
        responseScroll.setBorder(BorderFactory.createTitledBorder("API Response (Secrets Redacted)"));

        JPanel responsePanel = new JPanel(new BorderLayout(4, 4));
        responsePanel.add(statusLabel, BorderLayout.NORTH);
        responsePanel.add(responseScroll, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, requestPanel, responsePanel);
        split.setResizeWeight(0.5);
        add(split, BorderLayout.CENTER);

        sendButton.addActionListener(e -> sendRequest());
        cancelButton.addActionListener(e -> cancelInFlight());
        openCheckoutButton.addActionListener(e -> openValidatedCheckout());
        copyJsonButton.addActionListener(e -> {
            String text = responseArea.getText();
            if (text != null && !text.isEmpty()) {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
            }
        });
    }

    /** Cancels any background request and wipes transient credentials from memory. */
    void cancelAndClearSensitiveFields() {
        cancelInFlight();
        apiKeyField.setText("");
        apiSecretField.setText("");
        currentCheckoutUrl = null;
        openCheckoutButton.setEnabled(false);
        updateKeyClassification();
    }

    private void cancelInFlight() {
        if (activeWorker != null && !activeWorker.isDone()) {
            activeWorker.cancel(true);
        }
        activeWorker = null;
        sendButton.setEnabled(true);
        cancelButton.setEnabled(false);
    }

    private void updateKeyClassification() {
        char[] chars = apiKeyField.getPassword();
        try {
            if (chars.length == 0) {
                keyClassificationLabel.setForeground(defaultForeground());
                keyClassificationLabel.setText("Enter pk_live_*, pk_test_*, rk_live_*, or rk_test_* key.");
                return;
            }
            PaymosSecurity.KeyMetadata meta = PaymosSecurity.classifyApiKey(new String(chars));
            keyClassificationLabel.setForeground(OK_COLOR);
            keyClassificationLabel.setText(
                    meta.environment().displayName() + " · " + meta.role().displayName()
                            + " key (" + meta.maskedKey() + ")");
        } catch (IllegalArgumentException ex) {
            keyClassificationLabel.setForeground(ERR_COLOR);
            keyClassificationLabel.setText(ex.getLocalizedMessage());
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    private void sendRequest() {
        Operation op = (Operation) operationCombo.getSelectedItem();
        if (op == null) {
            return;
        }
        char[] keyChars = apiKeyField.getPassword();
        char[] secretChars = apiSecretField.getPassword();
        final String apiKey;
        final String apiSecret;
        try {
            apiKey = new String(keyChars);
            apiSecret = new String(secretChars);
        } finally {
            Arrays.fill(keyChars, '\0');
            Arrays.fill(secretChars, '\0');
        }

        final PaymosApiClient client;
        try {
            client = new PaymosApiClient(apiKey, apiSecret);
        } catch (IllegalArgumentException ex) {
            setError("Credential validation failed: " + PaymosSecurity.redactSecrets(ex.getLocalizedMessage(), apiSecret), "");
            return;
        }

        if (op == Operation.GET_BALANCES && client.keyMetadata().role() != PaymosSecurity.KeyRole.PAYOUT) {
            setError("GET /v1/balances requires a Payout key (rk_live_* or rk_test_*).", "");
            return;
        }

        // Snapshot form values on EDT before launching background SwingWorker
        final String projectId = createProjectIdField.getText();
        final String amount = createAmountField.getText();
        final String currency = String.valueOf(createCurrencyCombo.getSelectedItem());
        final String externalOrderId = createExternalOrderField.getText();
        final String listLimitText = listLimitField.getText().trim();
        final String listStatusText = listStatusField.getText().trim();
        final String listProjectId = listProjectIdField.getText();
        final String listCursor = listCursorField.getText();
        final String getInvoiceId = getInvoiceIdField.getText();
        final String cancelInvoiceId = cancelInvoiceIdField.getText();
        final String cancelReason = cancelReasonField.getText();

        cancelInFlight();
        currentCheckoutUrl = null;
        openCheckoutButton.setEnabled(false);
        sendButton.setEnabled(false);
        cancelButton.setEnabled(true);
        statusLabel.setForeground(defaultForeground());
        statusLabel.setText("Sending signed request to " + PaymosCatalog.DEFAULT_API_BASE_URL + "...");

        activeWorker = new SwingWorker<>() {
            @Override
            protected InspectorOutcome doInBackground() {
                try {
                    return executeOperation(
                            client, op, projectId, amount, currency, externalOrderId,
                            listLimitText, listStatusText, listProjectId, listCursor,
                            getInvoiceId, cancelInvoiceId, cancelReason
                    );
                } catch (PaymosApiClient.PaymosClientException ex) {
                    String safeMsg = PaymosSecurity.redactSecrets(ex.getLocalizedMessage(), apiSecret);
                    String body = formatProblem(ex.problemDetails(), safeMsg);
                    return new InspectorOutcome(false, safeMsg, body, null);
                } catch (IllegalArgumentException ex) {
                    String safeMsg = PaymosSecurity.redactSecrets(ex.getLocalizedMessage(), apiSecret);
                    return new InspectorOutcome(false, "Invalid request parameter: " + safeMsg, safeMsg, null);
                }
            }

            @Override
            protected void done() {
                if (activeWorker != this) {
                    return;
                }
                activeWorker = null;
                sendButton.setEnabled(true);
                cancelButton.setEnabled(false);
                if (isCancelled()) {
                    statusLabel.setForeground(defaultForeground());
                    statusLabel.setText("Request cancelled.");
                    return;
                }
                try {
                    InspectorOutcome outcome = get();
                    currentCheckoutUrl = outcome.validatedCheckoutUrl();
                    openCheckoutButton.setEnabled(currentCheckoutUrl != null);
                    statusLabel.setForeground(outcome.success() ? OK_COLOR : ERR_COLOR);
                    statusLabel.setText(outcome.statusSummary());
                    responseArea.setText(outcome.bodyText());
                    responseArea.setCaretPosition(0);
                } catch (CancellationException ignored) {
                    statusLabel.setForeground(defaultForeground());
                    statusLabel.setText("Request cancelled.");
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    setError("Request interrupted.", "");
                } catch (ExecutionException execEx) {
                    Throwable cause = execEx.getCause() != null ? execEx.getCause() : execEx;
                    String safe = PaymosSecurity.redactSecrets(cause.getClass().getSimpleName(), apiSecret);
                    setError("Unexpected request failure (" + safe + ").", "");
                }
            }
        };
        activeWorker.execute();
    }

    private static InspectorOutcome executeOperation(
            PaymosApiClient client,
            Operation op,
            String projectId,
            String amount,
            String currency,
            String externalOrderId,
            String listLimitText,
            String listStatusText,
            String listProjectId,
            String listCursor,
            String getInvoiceId,
            String cancelInvoiceId,
            String cancelReason
    ) {
        if (op == Operation.GET_TIME) {
            PaymosApiClient.ServerTimeResult time = client.getServerTime();
            String summary = "HTTP " + time.raw().statusCode() + " · " + time.raw().elapsedMillis()
                    + " ms · server_time=" + time.serverTime()
                    + " (local skew: " + time.skewSeconds() + "s)";
            String pretty = time.raw().parsedJson() != null
                    ? PaymosJson.prettyPrint(time.raw().parsedJson())
                    : time.raw().rawBody();
            return new InspectorOutcome(true, summary, pretty, null);
        }

        PaymosApiClient.ApiCallResult res = switch (op) {
            case CREATE_INVOICE -> client.createInvoice(
                    new PaymosApiClient.CreateInvoiceInput(projectId, amount, currency, externalOrderId));
            case LIST_INVOICES -> {
                Integer limit = listLimitText.isEmpty() ? null : Integer.parseInt(listLimitText);
                List<String> statuses = new ArrayList<>();
                if (!listStatusText.isEmpty()) {
                    for (String part : listStatusText.split(",")) {
                        if (!part.isBlank()) {
                            statuses.add(part.trim());
                        }
                    }
                }
                yield client.listInvoices(new PaymosApiClient.InvoiceListFilter(
                        limit, listCursor, listProjectId, statuses));
            }
            case GET_INVOICE -> client.getInvoice(getInvoiceId);
            case CANCEL_INVOICE -> client.cancelInvoice(cancelInvoiceId, cancelReason);
            case GET_BALANCES -> client.getBalances();
            case GET_TIME -> throw new IllegalStateException("Handled above.");
        };

        String summary = "HTTP " + res.statusCode() + " · " + res.elapsedMillis()
                + " ms · " + res.method() + " " + res.requestPathAndQuery()
                + " (" + client.keyMetadata().environment().displayName() + ")";
        String pretty = res.parsedJson() != null ? PaymosJson.prettyPrint(res.parsedJson()) : res.rawBody();
        return new InspectorOutcome(true, summary, pretty, res.validatedCheckoutUrl());
    }

    private static String formatProblem(PaymosApiClient.ProblemDetails problem, String fallback) {
        if (problem == null) {
            return fallback;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("RFC 9457 Problem Details\n");
        sb.append("------------------------\n");
        if (problem.status() != null) {
            sb.append("status: ").append(problem.status()).append('\n');
        }
        if (problem.code() != null) {
            sb.append("code:   ").append(problem.code()).append('\n');
        }
        if (problem.title() != null) {
            sb.append("title:  ").append(problem.title()).append('\n');
        }
        if (problem.detail() != null) {
            sb.append("detail: ").append(problem.detail()).append('\n');
        }
        if (problem.field() != null) {
            sb.append("field:  ").append(problem.field()).append('\n');
        }
        if (problem.type() != null) {
            sb.append("type:   ").append(problem.type()).append('\n');
        }
        if (!problem.errors().isEmpty()) {
            sb.append("\nField Errors:\n");
            for (PaymosApiClient.ProblemError item : problem.errors()) {
                sb.append(" - ");
                if (item.field() != null) {
                    sb.append(item.field()).append(": ");
                }
                sb.append("[").append(item.code()).append("] ").append(item.message()).append('\n');
            }
        }
        return sb.toString();
    }

    private void openValidatedCheckout() {
        if (currentCheckoutUrl == null) {
            return;
        }
        try {
            URI safe = PaymosSecurity.validateCheckoutUrl(currentCheckoutUrl.toString());
            HtmlBrowser.URLDisplayer.getDefault().showURL(safe.toURL());
        } catch (IllegalArgumentException | MalformedURLException ex) {
            DialogDisplayer.getDefault().notifyLater(
                    new NotifyDescriptor.Message("Unable to open checkout URL.", NotifyDescriptor.WARNING_MESSAGE));
        }
    }

    private void setError(String status, String body) {
        statusLabel.setForeground(ERR_COLOR);
        statusLabel.setText(status);
        if (!body.isEmpty()) {
            responseArea.setText(body);
        }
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
