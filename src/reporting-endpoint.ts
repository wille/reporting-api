import debug from 'debug';
import express, { Request, Response, NextFunction } from 'express';

import { Report, ContentSecurityPolicyReport } from './schemas';
import { SafeParseReturnType, ZodError } from 'zod';

const log = debug('reporting-api:endpoint');

export interface ReportingEndpointConfig {
    /**
     * Called when a report is received
     */
    onReport: (report: Report, req: Request) => any;

    /**
     * Called when a report validation error occured.
     *
     * This should not happen as the schemas are well relaxed but if a new type of
     * report is received then this function is used to track these reports so we
     * can take action on them.
     *
     * @param error The validation error
     * @param object The body of the report that failed the validation
     * @param req The request
     */
    onValidationError?: (
        error: ZodError | Error,
        body: any,
        req: Request
    ) => any;

    /**
     * Called when `onReport` or `onValidationError` throws or returns a rejected promise.
     *
     * Defaults to logging the error with `console.error`
     */
    onError?: (error: unknown, req: Request) => any;

    /**
     * Ignore reports caused by browser extensions, e.g. a CSP violation from
     * an extension's content script or a blocked `chrome-extension://` iframe
     */
    ignoreBrowserExtensions?: boolean;

    /**
     * Ignore deprecation reports with the given IDs
     *
     * @example ['AttributionReporting', 'Topics'] deprecated ad APIs
     */
    ignoredDeprecationIds?: string[];

    /**
     * The max age of reports in seconds. The reporting API is buffering
     * reports and can send more than one in a single report call
     */
    maxAge?: number;

    /**
     * Debug mode
     */
    debug?: boolean;

    /**
     * Set this field to enable CORS for reports sent cross origin to other domains.
     * A special value '*' can be set to allow any domain to send reports to your endpoint.
     *
     * @example 'https://example.com'
     * @example /https:\/\/(.*)\.example.com$/
     */
    allowedOrigins?: string | RegExp | (string | RegExp)[];
}

const BROWSER_EXTENSION_SCHEMES = [
    'chrome-extension',
    'moz-extension',
    'safari-web-extension',
    // Safari App Extensions, the predecessor of Safari Web Extensions
    'safari-extension',
];

/**
 * Report body fields that point at the resource causing the violation:
 *
 * - `sourceFile` the script that triggered it
 * - `blockedURL` the resource blocked by a CSP or COEP. Legacy `report-uri`
 *   reports only contain the scheme, e.g. `chrome-extension`
 * - `srcAttribute` the iframe of a `potential-permissions-policy-violation`
 */
const BROWSER_EXTENSION_FIELDS = ['sourceFile', 'blockedURL', 'srcAttribute'];

function isFromBrowserExtension(report: Report): boolean {
    const body: Record<string, unknown> = report.body;

    return BROWSER_EXTENSION_FIELDS.some((field) => {
        const value = body[field];

        return (
            typeof value === 'string' &&
            BROWSER_EXTENSION_SCHEMES.some(
                (scheme) => value === scheme || value.startsWith(scheme + ':')
            )
        );
    });
}

function filterReport(
    report: Report,
    {
        ignoreBrowserExtensions,
        maxAge,
        ignoredDeprecationIds,
    }: ReportingEndpointConfig
): boolean {
    if (ignoreBrowserExtensions && isFromBrowserExtension(report)) {
        log('browser extension report is ignored %O', report);
        return false;
    }

    // Reporting API v1 `age` is in milliseconds but our settings is in seconds
    if (maxAge && report.age > maxAge * 1000) {
        log('report is too old %O', report);
        return false;
    }

    if (
        report.type === 'deprecation' &&
        ignoredDeprecationIds?.includes(report.body.id)
    ) {
        log('deprecation report is ignored %O', report);
        return false;
    }

    return true;
}

function isOriginAllowed(
    origin: string,
    allowedOrigin: ReportingEndpointConfig['allowedOrigins']
): boolean {
    if (Array.isArray(allowedOrigin)) {
        return allowedOrigin.some((o) => isOriginAllowed(origin, o));
    } else if (allowedOrigin instanceof RegExp) {
        return allowedOrigin.test(origin);
    } else if (typeof allowedOrigin === 'string') {
        return allowedOrigin === origin;
    }

    return false;
}

/**
 * The Content-Type without parameters, e.g. `; charset=utf-8`
 */
function mimeType(req: Request): string {
    return (req.headers['content-type'] || '')
        .split(';')[0]
        .trim()
        .toLowerCase();
}

function createReportingEndpoint(config: ReportingEndpointConfig) {
    const { onReport, onValidationError, onError, allowedOrigins } = config;

    if (config.debug) {
        debug.enable('reporting-api:*');
    }

    /**
     * Calls a user callback without letting a thrown error or rejected promise
     * fail the request or crash the process
     */
    function safeCall(req: Request, fn: () => any) {
        const handleError = (err: unknown) => {
            log('callback error %O', err);
            if (!onError) {
                console.error('reporting-api: callback error', err);
                return;
            }

            const onErrorFailed = (e: unknown) =>
                console.error('reporting-api: onError threw', e);
            try {
                Promise.resolve(onError(err, req)).catch(onErrorFailed);
            } catch (e) {
                onErrorFailed(e);
            }
        };

        try {
            const result = fn();
            if (result && typeof result.then === 'function') {
                result.then(undefined, handleError);
            }
        } catch (err) {
            handleError(err);
        }
    }

    function handleReport<Input extends Report, Output extends Report>(
        result: SafeParseReturnType<Input, Output>,
        raw: any,
        req: Request
    ) {
        if (result.success) {
            const report = result.data;

            if (filterReport(report, config)) {
                safeCall(req, () => onReport(report, req));
                log('received report %j', report);
            } else {
                log('filtered %j', report);
            }
        } else {
            log('parse error %j', {
                raw,
                err: result.error,
            });
            if (onValidationError) {
                safeCall(req, () => onValidationError(result.error, raw, req));
            }
        }
    }

    return (req: Request, res: Response) => {
        if (req.method !== 'POST' && req.method !== 'OPTIONS') {
            res.setHeader('Allow', 'POST, OPTIONS');
            return res.sendStatus(405);
        }

        // If cross origin reports are allowed, setup CORS on both OPTIONS and POST.
        if (allowedOrigins) {
            const originHeader = req.headers.origin;

            if (config.allowedOrigins === '*') {
                res.setHeader('Access-Control-Allow-Origin', '*');
            } else if (
                originHeader &&
                isOriginAllowed(originHeader, allowedOrigins)
            ) {
                res.setHeader('Access-Control-Allow-Origin', originHeader);
                res.setHeader('Vary', 'Origin');
            }

            // Since reports are sent with a Content-Type header MIME type that is not considered 'simple' (https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS#simple_requests)
            // we will always get a preflight request
            if (req.method === 'OPTIONS') {
                res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
                res.setHeader('Access-Control-Allow-Methods', 'POST');

                // Capped at 7200 in Chrome
                // https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Max-Age#delta-seconds
                res.setHeader('Access-Control-Max-Age', '7200');

                return res.sendStatus(200);
            }
        }

        const version =
            typeof req.query.version === 'string'
                ? req.query.version
                : undefined;

        // CSP Level 2 Reports
        // See MDN docs: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy-Report-Only
        if (mimeType(req) === 'application/csp-report') {
            // Newer safari sends reports in the format `body: {...}` with no `age`
            if (typeof req.body?.body === 'object') {
                const { body, type, url } = req.body;
                const result = Report.safeParse({
                    body,
                    type,
                    url,
                    age: 0,
                    user_agent: req.headers['user-agent'] || '',
                    report_format: 'report-to-safari',
                    version,
                } satisfies Report);

                handleReport(result, req.body, req);
                return res.sendStatus(200);
            }

            // Express 5 leaves req.body undefined when the request has no body
            const body = req.body?.['csp-report'];

            if (!body) {
                log(
                    'application/csp-report without csp-report in body: %j',
                    req.body
                );
                if (onValidationError) {
                    safeCall(req, () =>
                        onValidationError(
                            new Error('Unknown application/csp-report report'),
                            req.body,
                            req
                        )
                    );
                }
                return res.sendStatus(400);
            }

            const v2body = {
                blockedURL: body['blocked-uri'],
                columnNumber: body['column-number'],

                // Older Firefox doesn't set the disposition so we track it in the query params
                disposition: body['disposition'] || req.query.disposition,

                documentURL: body['document-uri'],

                // `violated-directive` is deprecated in favor of `effective-directive`
                effectiveDirective:
                    body['effective-directive'] || body['violated-directive'],
                lineNumber: body['line-number'],
                originalPolicy: body['original-policy'],

                referrer: body['referrer'],
                sample: body['script-sample'],
                sourceFile: body['source-file'],
                statusCode: body['status-code'],
            } satisfies ContentSecurityPolicyReport;

            const result = Report.safeParse({
                body: v2body,

                type: 'csp-violation',
                url: body['document-uri'],

                // CSP Level 2 reports are sent off directly by the browser
                age: 0,

                user_agent: req.headers['user-agent'] || '',

                report_format: 'report-uri',

                version,
            } satisfies Report);

            handleReport(result, req.body, req);

            return res.sendStatus(200);
        }

        // Modern reporting API
        if (Array.isArray(req.body)) {
            for (const raw of req.body) {
                // Entries that aren't objects, e.g. `null`, fail validation
                const result = Report.safeParse({
                    body: raw?.body,
                    type: raw?.type,
                    age: raw?.age,
                    url: raw?.url,
                    user_agent: raw?.user_agent,
                    report_format: 'report-to',
                    version,
                } satisfies Report);

                handleReport(result, raw, req);
            }
        }

        return res.sendStatus(200);
    };
}

const bodyParser = express.json({
    type: [
        // Reporting API v0, Reporting API v1
        'application/reports+json',

        // CSP Level 2 reports
        // Does not rely on the reporting API and is set through the deprecated `report-uri` attribute on the CSP header
        // https://developer.chrome.com/blog/reporting-api-migration#migration_steps_for_csp_reporting
        'application/csp-report',
    ],
    strict: true,
    limit: '200kb',
});

/**
 * Express route to collect reports
 */
export const reportingEndpoint = (config: ReportingEndpointConfig) => [
    bodyParser,
    createReportingEndpoint(config),
];
