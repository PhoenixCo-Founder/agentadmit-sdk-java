package com.agentadmit;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Confirm-each-time (2.1.0): the amount, currency and payee of THIS action,
 * sent on the verify call as {@code action_amount}, {@code action_currency}
 * and {@code action_payee}. The hosted confirmation page shows them as
 * reported by your app, and the person's passkey signature covers them.
 *
 * <p>The values are sent exactly as you give them: no trim, no case change,
 * no number formatting, and no check of the SDK's own. The hosted service is
 * the one judge of the form (for example {@code "50.00"} with {@code "USD"});
 * a value it does not accept comes back as
 * {@link AgentAdmitException.ActionFieldsRejectedError}. The amount is the one
 * your app reports: AgentAdmit does not see your payment.
 *
 * <p>Construction refuses only what JSON could not carry unchanged: a
 * {@code null} or empty amount or currency, and a string holding a lone
 * surrogate (it would reach the wire as a different character). The message
 * never repeats the value.
 *
 * @param amount   the amount as a decimal string, as your app will charge it
 * @param currency the ISO 4217 currency code
 * @param payee    who receives the money, as your app names them, or {@code null}
 */
public record ActionMoney(String amount, String currency, String payee) {

    /**
     * Validates the three values; see the class description.
     *
     * @param amount   the amount as a decimal string
     * @param currency the ISO 4217 currency code
     * @param payee    the payee, or {@code null}
     * @throws IllegalArgumentException when a value cannot be sent unchanged
     */
    public ActionMoney {
        if (amount == null || amount.isEmpty()) {
            throw new IllegalArgumentException("ActionMoney needs an amount");
        }
        if (currency == null || currency.isEmpty()) {
            throw new IllegalArgumentException("ActionMoney needs a currency");
        }
        if (hasLoneSurrogate(amount) || hasLoneSurrogate(currency)
                || (payee != null && hasLoneSurrogate(payee))) {
            throw new IllegalArgumentException("ActionMoney value holds a lone surrogate and cannot be sent unchanged");
        }
    }

    /**
     * Money without a payee.
     *
     * @param amount   the amount as a decimal string
     * @param currency the ISO 4217 currency code
     * @return the value
     */
    public static ActionMoney of(String amount, String currency) {
        return new ActionMoney(amount, currency, null);
    }

    /**
     * Money with a payee.
     *
     * @param amount   the amount as a decimal string
     * @param currency the ISO 4217 currency code
     * @param payee    the payee as your app names them
     * @return the value
     */
    public static ActionMoney of(String amount, String currency, String payee) {
        return new ActionMoney(amount, currency, payee);
    }

    /**
     * Reads the money of THIS action from the inbound request, for
     * {@link AgentAdmitFilter.Options#withActionMoney(Provider)}.
     *
     * <p>Return {@code null} when this request moves no money: the verify
     * call then carries none of the three fields. Any exception (including
     * one from constructing {@link ActionMoney}) FAILS the call with HTTP 500
     * {@code server_error}: nothing is sent to verify and the handler does
     * not run, because a money value you meant the person to sign must never
     * vanish silently. Your exception is kept, server side only, on the
     * request attribute {@value AgentAdmitFilter#ACTION_MONEY_ERROR_ATTRIBUTE}
     * as an {@link AgentAdmitException.ActionMoneyOptionError} (see
     * {@code getAppError()}), and is never written to the response. A route
     * that gives money must also declare the scope it enforces (the
     * auto-configured resolver does for {@code @RequireScope}); money without
     * a resolvable scope fails the call the same way.
     */
    @FunctionalInterface
    public interface Provider {
        /**
         * Read the money of this action.
         *
         * @param request the inbound request
         * @param body    a copy of the raw request body bytes (empty for a bodyless request)
         * @return the money, or {@code null} when this request moves none
         */
        ActionMoney money(HttpServletRequest request, byte[] body);
    }

    private static boolean hasLoneSurrogate(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                    i++;
                    continue;
                }
                return true;
            }
            if (Character.isLowSurrogate(c)) return true;
        }
        return false;
    }
}
