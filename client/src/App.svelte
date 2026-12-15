<script>
    import {onMount} from "svelte";
    import {studentDetails, submitStudentDetails, customAgreementUrl, features, educationItemNames} from "./api";
    import {getParameterByName} from "./utils/queryParameters";
    import nl from "./locale/nl";
    import en from "./locale/en";
    import Autocomplete from './Autocomplete.svelte';
    import Stepper from './Stepper.svelte';
    import mail from "./icons/mail.svg?raw";
    import pdf from "./icons/pdf.svg?raw";
    import download from "./icons/download.svg?raw";

    const FIELD_ORDER = ["naam", "adres", "email", "telefoon", "opleiding", "studiefase", "studentnummer"];

    let lang = (getParameterByName("lang") || localStorage.getItem("lang") || navigator.language || "nl").toLowerCase().substring(0, 2);
    $: messages = lang === "en" ? en : nl;
    $: dateLocale = lang === "en" ? "en-GB" : "nl-NL";

    //Switch language in place rather than reloading the page - a reload would wipe any values the
    //student already typed into the form (and any in-progress stage such as "ready") since nothing
    //client-side survives a full navigation.
    const changeLanguage = newLang => () => {
        lang = newLang;
        localStorage.setItem("lang", newLang);
        const urlSearchParams = new URLSearchParams(window.location.search);
        urlSearchParams.set("lang", newLang);
        history.replaceState(null, "", `${window.location.pathname}?${urlSearchParams.toString()}`);
    };

    const correlationID = getParameterByName("correlationID");

    // stage: loading -> form -> submitting -> ready | error
    let stage = "loading";
    let displayedFields = [];
    let values = {};
    let catalogUrl = null;
    let brokerUrl = null;
    let downloadClicked = false;
    let educationNames = []
    let manualEnrolment = false;
    // Best-effort course/institution summary carried through from the broker - may be partially or
    // entirely absent (e.g. an older enrolment, or fields the broker never resolved), so every piece of
    // the UI that reads from it renders conditionally instead of assuming it's complete.
    let customAgreement = {};

    const formatDate = isoDate => isoDate ? new Date(isoDate).toLocaleDateString(dateLocale, {
        day: "numeric", month: "short", year: "numeric"
    }) : null;

    $: stepperStep = stage === "ready" ? 3 : 2;
    $: currentStepLabel = stage === "ready" ? messages.stepper.step3 : messages.stepper.step2;
    $: registeringForText = customAgreement.gastinstellingNaam &&
        messages.registeringFor.replace("{{guest}}", customAgreement.gastinstellingNaam);
    $: readyToDoTexts = (messages.readyToDos || []).map(todo => todo
        .replace("{{home}}", customAgreement.thuisinstellingNaam ? ` (${customAgreement.thuisinstellingNaam})` : "")
        .replace("{{guest}}", customAgreement.gastinstellingNaam ? ` (${customAgreement.gastinstellingNaam})` : ""));
    $: pdfTitleText = customAgreement.moduleNaam ?
        `${messages.pdfTitlePrefix} ${customAgreement.moduleNaam}` : messages.pdfTitlePrefix;
    $: startDateText = formatDate(customAgreement.onderwijsperiodeStart);
    $: endDateText = formatDate(customAgreement.onderwijsperiodeEind);

    // load educationItemNames to show in the autocomplete control,
    // if it fails we don't care too much, the control will still function as a regular input
    educationItemNames()
        .then(newEducationNames => { educationNames = newEducationNames })
        .catch(() => {});

    features()
        .then(res => {
            catalogUrl = res.catalogUrl;
            brokerUrl = res.brokerUrl;
        })
        .catch(() => {});

    const submit = () => {
        stage = "submitting";
        submitStudentDetails({correlationID, ...values})
            .then(() => {
                if (manualEnrolment) {
                    stage = "ready";
                } else {
                    // Normal flow still needs the automated SIS registration call - send the browser
                    // back to the broker's step=enroll, which triggers POST /api/start there.
                    window.location.href = `${brokerUrl}/?step=enroll&correlationID=${encodeURIComponent(correlationID)}`;
                }
            })
            .catch(() => {
                stage = "error";
            });
    };

    onMount(() => {
        if (!correlationID) {
            stage = "error";
            return;
        }
        studentDetails(correlationID)
            .then(res => {
                manualEnrolment = res.manualEnrolment;
                customAgreement = res.customAgreement || {};
                const missingFields = FIELD_ORDER.filter(field => res.fields[field] && res.fields[field].missing);
                //The name should always be editable, even when it's already known (e.g. from
                //SURFconext), since that source isn't necessarily the name the student wants to use.
                displayedFields = missingFields.includes("naam") ? missingFields : ["naam", ...missingFields];
                displayedFields.forEach(field => {
                    const known = res.fields[field] && res.fields[field].value;
                    values[field] = known || "";
                });
                stage = "form";
            })
            .catch(() => {
                stage = "error";
            });
    });

    $: allFilled = displayedFields.every(field => values[field] && values[field].trim().length > 0);
</script>

<style lang="scss">
    :global(body) {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: #f5f7f8;
        margin: 0;
    }

    .eu-header {
        width: 100%;
        display: flex;
        background-color: #004C97;
        padding: 12px 0;

        @media (max-width: 1000px) {
            padding: 12px 20px;
        }

        .eu-header-inner {
            width: 990px;
            color: white;
            margin: 0 auto;
            display: flex;
            align-items: center;

            .left {
                font-size: 26px;
                font-weight: 500;
                margin: 0;
            }

            .language-switcher {
                margin-left: auto;

                ul {
                    list-style: none;
                    margin: 0;
                    padding: 0;

                    li {
                        display: inline-block;
                        padding: 0 4px;

                        a {
                            color: #a9c6e6;
                            text-decoration: none;
                            font-weight: normal;
                        }
                    }

                    li.active a {
                        color: white;
                        font-weight: 500;
                        cursor: default;
                    }
                }
            }

            a.right {
                margin-left: 16px;
                color: white;
                text-decoration: none;
            }
        }
    }

    .top-container {
        max-width: 990px;
        margin: 20px auto 0 auto;
        padding: 0 20px;
        box-sizing: border-box;

        .breadcrumb {
            font-size: 14px;
            color: #353535;

            a {
                color: #353535;
            }

            span.sep {
                margin: 0 6px;
                color: #8a8f94;
            }
        }
    }

    .page {
        max-width: 520px;
        margin: 40px auto;
        padding: 32px;
        background: white;
        border-radius: 8px;
        box-shadow: 0 1px 4px rgba(0, 0, 0, 0.1);
    }

    .ready-container {
        max-width: 990px;
        margin: 0 auto 40px auto;
        padding: 0 20px;
        box-sizing: border-box;
    }

    .ready-card {
        background: white;
        border: 1px solid #CBD0D5;
        border-radius: 10px;
        padding: 32px;
    }

    .badge {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 6px 14px;
        border-radius: 999px;
        background-color: #DCF5E8;
        color: #0a6b3f;
        font-size: 14px;
        margin-bottom: 16px;

        :global(svg) {
            width: 16px;
            height: 16px;
        }
    }

    h1 {
        font-size: 22px;
        margin: 0 0 8px 0;
        color: #1a1a1a;
    }

    p.intro {
        color: #5d6872;
        margin-bottom: 24px;
        line-height: 1.5;
    }

    .pdf-box {
        display: flex;
        align-items: center;
        gap: 14px;
        background-color: #F3F4F6;
        border-radius: 8px;
        padding: 16px 20px;
        margin-bottom: 24px;

        :global(svg) {
            width: 32px;
            height: 32px;
            flex-shrink: 0;
            color: #353535;
        }

        .pdf-title {
            font-weight: 500;
            color: #1a1a1a;
        }

        .pdf-subtitle {
            color: #5d6872;
            font-size: 14px;
        }
    }

    hr.divider {
        border: none;
        border-top: 1px solid #EEEFF1;
        margin: 0 0 24px 0;
    }

    h2.what-next {
        font-size: 18px;
        margin: 0 0 16px 0;
    }

    ol.todos {
        list-style: none;
        margin: 0 0 28px 0;
        padding: 0;

        li {
            display: flex;
            align-items: flex-start;
            gap: 14px;
            margin-bottom: 14px;

            .num {
                flex-shrink: 0;
                width: 26px;
                height: 26px;
                border-radius: 50%;
                background-color: #EEEFF1;
                color: #1a1a1a;
                font-weight: 500;
                font-size: 14px;
                display: flex;
                align-items: center;
                justify-content: center;
            }

            span.text {
                padding-top: 2px;
            }
        }
    }

    label {
        display: block;
        font-weight: 500;
        margin-bottom: 6px;
        color: #1a1a1a;
    }

    .field {
        margin-bottom: 20px;
    }

    input {
        width: 100%;
        box-sizing: border-box;
        padding: 10px 12px;
        border: 1px solid #cecccc;
        border-radius: 4px;
        font-size: 15px;

        &:focus {
            outline: none;
            border-color: #1279c5;
        }
    }

    .actions {
        display: flex;
        gap: 12px;
        align-items: center;
        margin-top: 8px;
    }

    button, a.button {
        padding: 10px 24px;
        background-color: #1279c5;
        border: none;
        border-radius: 4px;
        color: white;
        font-weight: 500;
        font-size: 15px;
        cursor: pointer;
        text-decoration: none;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        box-sizing: border-box;

        &:disabled {
            cursor: not-allowed;
            background-color: #efefef;
            color: #ababab;
        }

        &:hover:not(:disabled) {
            background-color: #225fb1;
        }

        &.secondary {
            background-color: white;
            color: #5d6872;
            border: 1px solid #5d6872;

            &:hover {
                background-color: #f8f8f8;
                color: black;
            }
        }

        :global(svg) {
            width: 16px;
            height: 16px;
        }
    }

    .course-section {
        margin-top: 32px;

        h3.registering-for {
            font-size: 18px;
            margin: 0 0 16px 0;
        }

        .course-card {
            background: white;
            border: 1px solid #CBD0D5;
            border-radius: 10px;
            padding: 24px;

            .course-header {
                display: flex;
                align-items: baseline;
                gap: 14px;
                flex-wrap: wrap;

                h4 {
                    font-size: 20px;
                    margin: 0;
                }

                .start-date {
                    color: #008741;
                    font-weight: 500;
                }

                .end-date {
                    color: #5d6872;
                    font-size: 14px;
                }
            }

            .course-sub {
                color: #5d6872;
                margin: 6px 0 14px 0;
            }

            .tags {
                display: flex;
                gap: 8px;
                flex-wrap: wrap;

                .tag {
                    border: 1px solid #CBD0D5;
                    border-radius: 999px;
                    padding: 4px 12px;
                    font-size: 14px;
                    color: #353535;
                }
            }
        }
    }

    .error {
        color: #bd0202;
    }

    .note {
        color: #5d6872;
    }
</style>

{#if stage === "form" || stage === "ready"}
    <div class="eu-header">
        <div class="eu-header-inner">
            <h2 class="left">{messages.header}</h2>
            <div class="language-switcher">
                <ul>
                    <li class={lang === "nl" ? "active" : "non_active"}>
                        <a href="?lang=nl" on:click|preventDefault={changeLanguage("nl")}>NL</a>
                    </li>
                    <li class={lang === "en" ? "active" : "non_active"}>
                        <a href="?lang=en" on:click|preventDefault={changeLanguage("en")}>EN</a>
                    </li>
                </ul>
            </div>
            {#if catalogUrl}
                <a class="right" href={catalogUrl}>{messages.backToEduXchange}</a>
            {/if}
        </div>
    </div>
    <div class="top-container">
        <p class="breadcrumb">
            {#if catalogUrl}
                <a href={catalogUrl}>{messages.breadcrumbExplore}</a>
            {:else}
                <span>{messages.breadcrumbExplore}</span>
            {/if}
            {#if customAgreement.moduleNaam}
                <span class="sep">&gt;</span><span>{customAgreement.moduleNaam}</span>
            {/if}
            <span class="sep">&gt;</span><span>{messages.breadcrumbRegister}</span>
            <span class="sep">&gt;</span><span>{currentStepLabel}</span>
        </p>
        <Stepper steps={[messages.stepper.step1, messages.stepper.step2, messages.stepper.step3, messages.stepper.step4]}
                 current={stepperStep}/>
    </div>
{/if}
{#if stage === "loading" || stage === "submitting" || stage === "error"}
    <div class="page">
        {#if stage === "error"}
            <p class="error">{messages.error}</p>
        {:else}
            <p class="note">{stage === "submitting" ? messages.submitting : messages.loading}</p>
        {/if}
    </div>
{:else if stage === "form"}
    <div class="page">
        <h1>{messages.title}</h1>
        <p class="intro">{messages.intro}</p>
        <form on:submit|preventDefault={submit}>
            {#each displayedFields as field (field)}
                <div class="field">
                    <label for={field}>{messages.labels[field]}</label>
                    {#if field === 'opleiding'}
                        <Autocomplete
                            id={field}
                            dropdownItems={educationNames}
                            placeholder={messages.placeholders[field]}
                            bind:value={values[field]}
                        />
                    {:else}
                        <input
                            id={field}
                            type={field === 'email' ? 'email' : 'text'}
                            placeholder={messages.placeholders[field]}
                            bind:value={values[field]}
                            required
                        />
                    {/if}
                </div>
            {/each}
            <button type="submit" disabled={!allFilled}>
                {messages.submit}
            </button>
        </form>
    </div>
{:else if stage === "ready"}
    <div class="ready-container">
        <div class="ready-card">
            <span class="badge">{@html mail}<span>{messages.sentByEmail}</span></span>
            <h1>{messages.readyTitle}</h1>
            <p class="intro">{messages.readyIntro}</p>
            <div class="pdf-box">
                {@html pdf}
                <div>
                    <div class="pdf-title">{pdfTitleText}</div>
                    <div class="pdf-subtitle">{messages.pdfSubtitle}</div>
                </div>
            </div>
            <hr class="divider"/>
            <h2 class="what-next">{messages.whatNext}</h2>
            <ol class="todos">
                {#each readyToDoTexts as todo, i}
                    <li>
                        <span class="num">{i + 1}</span>
                        <span class="text">{todo}</span>
                    </li>
                {/each}
            </ol>
            <div class="actions">
                <a class="button" href={customAgreementUrl(correlationID)} target="_blank" rel="noopener"
                   on:click={() => downloadClicked = true}>
                    {@html download}
                    <span>{messages.download}</span>
                </a>
                <button type="button" class="button secondary" disabled={!downloadClicked}
                        on:click={() => window.location.href = `${brokerUrl}/?step=almost&correlationID=${encodeURIComponent(correlationID)}`}>
                    {messages.continue}
                </button>
            </div>
        </div>
        {#if registeringForText}
            <div class="course-section">
                <h3 class="registering-for">{registeringForText}</h3>
                <div class="course-card">
                    <div class="course-header">
                        <h4>{customAgreement.moduleNaam}</h4>
                        {#if startDateText}<span class="start-date">{startDateText}</span>{/if}
                        {#if endDateText}<span class="end-date">{endDateText}</span>{/if}
                    </div>
                    <p class="course-sub">
                        {customAgreement.gastinstellingNaam}{customAgreement.moduleCode ? ` · ${customAgreement.moduleCode}` : ""}
                    </p>
                    {#if customAgreement.aantalEc}
                        <div class="tags">
                            <span class="tag">{customAgreement.aantalEc} {messages.ects}</span>
                        </div>
                    {/if}
                </div>
            </div>
        {/if}
    </div>
{/if}
