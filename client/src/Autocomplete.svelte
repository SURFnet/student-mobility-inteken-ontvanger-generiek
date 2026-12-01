<script lang="ts">
  import type { KeyboardEventHandler } from 'svelte/elements';

  let {
    id,
    dropdownItems,
    placeholder,
    value = $bindable()
  }: {
    id: string;
    dropdownItems: string[];
    placeholder: string;
    value: string | undefined;
  } = $props();

  let highlightedIdx: number = $state(0);
  let showDropdown: boolean = $state(false);

  let inputValue: string = $derived(value ?? '');

  let sortedDropdownItems: string[] = $derived(dropdownItems.sort((a, b) => a.localeCompare(b)));
  let filteredDropdownItems: string[] = $derived(
    sortedDropdownItems
      .filter((dropdownItem) => getInputValueIdxInDropdownItem(dropdownItem) >= 0)
      .filter((_, index) => index < 2000) // restrict to 2000 items. I don't expect there to be more, but lets be safe. A giant amount of items might kill browser performance since we don't do any virtualization yet. 2000 seems to be still fine even on a very crappy mobile phone.
  );
  let filteredDropdownItemsDisplayData = $derived(
    filteredDropdownItems.map((dropdownItem) => {
      const inputValueIdx = getInputValueIdxInDropdownItem(dropdownItem);
      if (inputValueIdx === -1) {
        // should never happen
        return {
          value: dropdownItem,
          displayData: { preInputValue: dropdownItem, inputValue: '', postInputValue: '' }
        };
      }
      return {
        value: dropdownItem,
        displayData: {
          preInputValue: dropdownItem.substring(0, inputValueIdx),
          inputValue: dropdownItem.substring(inputValueIdx, inputValueIdx + inputValue.length),
          postInputValue: dropdownItem.substring(inputValueIdx + inputValue.length)
        }
      };
    })
  );

  $effect(() => {
    // reset highlightedIdx whenever inputValue changes
    // eslint-disable-next-line @typescript-eslint/no-unused-expressions
    inputValue;
    highlightedIdx = 0;
  });
  $effect(() => {
    const highlightedDropdownItem = dropdown.childNodes[highlightedIdx];
    if (highlightedDropdownItem instanceof HTMLElement) {
      if (!isDropdownItemInDropdown(highlightedDropdownItem)) {
        highlightedDropdownItem.scrollIntoView();
      }
    }
  });

  let searchInput: HTMLInputElement;
  let dropdown: HTMLDivElement;

  function isDropdownItemInDropdown(dropdownItem: HTMLElement) {
    const dropdownItemRect = dropdownItem.getBoundingClientRect();
    const dropdownRect = dropdown.getBoundingClientRect();

    return (
      dropdownItemRect.top >= dropdownRect.top && dropdownItemRect.bottom <= dropdownRect.bottom
    );
  }

  const getInputValueIdxInDropdownItem = (dropdownItem: string) =>
    dropdownItem.toLowerCase().indexOf(inputValue.toLowerCase());

  const onkeydown: KeyboardEventHandler<HTMLElement> = (e) => {
    showDropdown = true;
    switch (e.key) {
      case 'ArrowDown':
        if (highlightedIdx < filteredDropdownItems.length - 1) {
          highlightedIdx++;
        }
        e.preventDefault();
        return;
      case 'ArrowUp':
        if (highlightedIdx > 0) {
          highlightedIdx--;
        }
        e.preventDefault();
        return;
      case 'Enter':
        setDropdownItem(filteredDropdownItems[highlightedIdx]);
        return;
      case 'Escape':
        showDropdown = false;
        return;
    }
  };

  const setDropdownItem = (dropdownItem: string) => {
    value = dropdownItem;
    showDropdown = false;
    searchInput.focus();
  };

  const eventTargetInDropdown = (eventTarget: EventTarget | null) =>
    eventTarget instanceof HTMLElement && eventTarget.parentElement === dropdown;
</script>

<div class="autocomplete">
  <input
    {id}
    type="text"
    {placeholder}
    bind:this={searchInput}
    bind:value
    required
    {onkeydown}
    onfocus={(e) => {
      if (!eventTargetInDropdown(e.relatedTarget)) {
        showDropdown = true;
      }
    }}
    onblur={(e) => {
      if (!eventTargetInDropdown(e.relatedTarget)) {
        showDropdown = false;
      }
    }}
  />
  <div
    class="dropdown"
    bind:this={dropdown}
    hidden={filteredDropdownItemsDisplayData.length === 0 || !showDropdown}
  >
    {#each filteredDropdownItemsDisplayData as dropdownItemDisplayData, i (dropdownItemDisplayData.value)}
      <div
        class="dropdown-item"
        class:highlighted-dropdown-item={i === highlightedIdx}
        onclick={() => setDropdownItem(dropdownItemDisplayData.value)}
        {onkeydown}
        role="button"
        tabindex={i}
      >
        <span>{dropdownItemDisplayData.displayData.preInputValue}</span><span>
          <strong>{dropdownItemDisplayData.displayData.inputValue}</strong>
        </span><span>{dropdownItemDisplayData.displayData.postInputValue}</span>
      </div>
    {/each}
  </div>
</div>

<style>
  div.autocomplete {
    position: relative;
    display: inline-block;
    width: 100%;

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

    .dropdown {
      position: absolute;
      top: 40px;
      max-height: 320px;
      overflow-y: scroll;
      border: 1px solid #cecccc;
      font-size: 15px;

      .dropdown-item {
        border-bottom: 1px solid #cecccc;
        z-index: 99;
        top: 100%;
        padding: 10px 12px;
        cursor: pointer;
        background-color: #fff;

        &:hover {
          background-color: color-mix(in srgb, #1279c5 80%, white);
          color: white;
        }

        &.highlighted-dropdown-item {
          background-color: #1279c5;
          color: #ffffff;
        }
      }
    }
  }
</style>
