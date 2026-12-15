<script>
    import check from "./icons/check.svg?raw";

    export let steps = [];
    export let current = 1;
</script>

<style lang="scss">
    .stepper {
        display: flex;
        gap: 20px;
        margin: 32px 0;
    }

    .step {
        flex: 1;
        display: flex;
        flex-direction: column;
        gap: 10px;

        .bar {
            height: 4px;
            border-radius: 2px;
            background-color: #C9D6E8;
        }

        .pill {
            align-self: flex-start;
            display: flex;
            align-items: center;
            gap: 6px;
            padding: 6px 14px;
            border-radius: 999px;
            border: 1px solid #CBD0D5;
            background-color: white;
            color: #5d6872;
            font-size: 14px;

            :global(svg) {
                width: 12px;
                height: 12px;
            }
        }

        &.completed {
            .bar {
                background-color: #0F9D58;
            }

            .pill {
                border-color: transparent;
                background-color: #DCF5E8;
                color: #0a1a12;

                :global(svg) {
                    color: #0F9D58;
                }
            }
        }

        &.active {
            .bar {
                background-color: #1279c5;
            }

            .pill {
                border-color: transparent;
                background-color: #DCEAFB;
                color: #0a1a2e;
                font-weight: 500;
            }
        }
    }
</style>

<div class="stepper">
    {#each steps as label, i}
        <div class="step" class:completed={i + 1 < current} class:active={i + 1 === current}>
            <div class="bar"></div>
            <div class="pill">
                {#if i + 1 < current}
                    <span>{@html check}</span>
                {/if}
                <span>{i + 1} &middot; {label}</span>
            </div>
        </div>
    {/each}
</div>
