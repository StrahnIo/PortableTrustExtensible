// Assuming you have your metadata types defined in a file,
// for example, from the TypeScript schema we generated earlier.

/**
 * humanParseMetadata takes a parsed PTX metadata payload and formats it into a
 * beautiful, human-readable report by calling the provided printer function.
 *
 * @param metadata The SignedMetadataPayload object to parse.
 * @param printer A function that takes a single string and prints it.
 * @param validationErrors Optional array of validation errors to display
 * @param errorFields Optional set of field names that have errors (for red highlighting)
 */
export function humanParseMetadata(
    metadata,
    printer,
    validationErrors = [],
    errorFields = new Set()
) {
    const startMsg = " BEGIN PROOF OF TRUST ";
    const startSide = Math.max(0, Math.floor((64 - startMsg.length) / 2));
    printer('\n' + "=".repeat(startSide) + startMsg + "=".repeat(64 - startSide - startMsg.length));
    printer('');

    // Display validation errors if present (in red)
    if (validationErrors.length > 0) {
        printer('\x1b[31m[ VALIDATION ERRORS ]\x1b[0m');
        validationErrors.forEach(error => {
            printer(`\x1b[31m  ✖  ${error}\x1b[0m`);
        });
        printer('');
    }

    // --- 1. Print the Purpose Section ---
    printer('[ PURPOSE ]');
    if (metadata.purpose) {
        const { scope, audience, nonce, creationTimestamp, expirationTimestamp } = metadata.purpose;

        // Display scope in red if it has validation errors
        const scopeColor = errorFields.has('scope') ? '\x1b[31m' : '';
        const scopeReset = errorFields.has('scope') ? '\x1b[0m' : '';
        printer(`  ► Scope:      ${scopeColor}${scope || '(not specified)'}${scopeReset}`);

        // Handle audience being a string or an array of strings, display in red if errors
        const audienceText = Array.isArray(audience) ? audience.join(', ') : audience;
        const audienceColor = errorFields.has('audience') ? '\x1b[31m' : '';
        const audienceReset = errorFields.has('audience') ? '\x1b[0m' : '';
        printer(`  ► Audience:   ${audienceColor}${audienceText || '(not specified)'}${audienceReset}`);

        // Convert timestamps to human-readable ISO strings
        printer(`  ► Created:    ${new Date(creationTimestamp * 1000).toISOString()}`);
        printer(`  ► Expires:    ${new Date(expirationTimestamp * 1000).toISOString()}`);
        printer(`  ► Nonce:      ${nonce}`);
    } else {
        printer('  (Purpose section not found)');
    }
    printer('');

    // --- 2. Print the Statement Section (if it exists) ---
    if (metadata.statement) {
        printer('[ STATEMENT ]');
        printer(`  ► "${metadata.statement}"`);
        printer('');
    }

    // --- 3. Print the Entities Section ---
    if (metadata.entities && metadata.entities.length > 0) {
        printer(`[ ASSOCIATED ENTITIES: ${metadata.entities.length} ]`);
        printer('');

        metadata.entities.forEach((entity, index) => {
            printer(`  ENTITY #${index + 1}: ${entity.type}`);
            printEntityDetails(entity, printer);
            printer(''); // Add space between entities
        });
    } else {
        printer('[ ASSOCIATED ENTITIES: 0 ]');
        printer('');
    }

    const endMsg = " END OF REPORT ";
    const endSide = Math.max(0, Math.floor((64 - endMsg.length) / 2));
    printer("=".repeat(endSide) + endMsg + "=".repeat(64 - endSide - endMsg.length));
}

/**
 * A helper function to print the details of a single entity with proper formatting.
 * @param entity The Entity object.
 * @param printer The printer function.
 */
function printEntityDetails(entity, printer) {
    const details = [];

    // Common details
    details.push({ label: 'Name', value: entity.name });
    if (entity.websiteURL) details.push({ label: 'Website', value: entity.websiteURL });
    if (entity.email) details.push({ label: 'Contact', value: entity.email });

    // Type-specific details
    if (entity.type === 'PERSON') {
        if (entity.role) details.push({ label: 'Role', value: entity.role });
        if (entity.identities) {
            entity.identities.forEach(id => {
                details.push({ label: 'Identity', value: `${id.provider}.com/${id.username}` });
            });
        }
    } else if (entity.type === 'ORGANIZATION') {
        if (entity.department) details.push({ label: 'Department', value: entity.department });
        if (entity.location) details.push({ label: 'Location', value: entity.location });
    }

    // Print the formatted lines
    details.forEach((detail, i) => {
        const isLast = i === details.length - 1;
        const prefix = isLast ? '  └─ ' : '  ├─ ';
        const labelPadded = (detail.label + ':').padEnd(12, ' ');
        printer(`${prefix}${labelPadded}${detail.value}`);
    });
}

// ===================================================================
//                        EXAMPLE USAGE
// ===================================================================
/*
// Assuming you have a 'metadata' object of type SignedMetadataPayload

const mockMetadata: SignedMetadataPayload = {
    purpose: {
        scope: "domain-control:prove:linkedin-profile-2025",
        audience: "https://linkedin.com",
        nonce: "p9b7ml9bp4b",
        creationTimestamp: 1766437981,
        expirationTimestamp: 1797973981,
    },
    statement: "This proof attests to my administrative control over the domain stygian.io.",
    entities: [
        {
            type: "ORGANIZATION",
            name: "Stygian Solutions Inc.",
            websiteURL: "https://stygian.io",
            email: "contact@stygian.io",
        },
        {
            type: "PERSON",
            name: "Levi Ackerman",
            role: "Lead Developer",
            identities: [{ provider: "github", username: "leviackerman" }]
        }
    ]
};

// To use it, simply call:
humanParseMetadata(mockMetadata, console.log);
*/